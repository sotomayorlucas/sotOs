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

## 3b · DIAGNOSED · the inbound bytepipe ring drops frames silently

**Root cause found 2026-08-24.** The ~2% of SSH sessions that fail under
concurrency are losing inbound frames on the orch -> net-synth request ring.
The ring is lossy by construction and says nothing when it loses.

    /* include/sotnet/bytepipe.h */
    static inline uint32_t bytepipe_push(bytepipe_ring_t *r,
                                         const uint8_t *src, uint32_t n)
    {
        if (n > BYTEPIPE_DATA_BYTES) n = BYTEPIPE_DATA_BYTES;
        uint32_t w = r->w;
        for (uint32_t i = 0; i < n; ++i)
            r->data[(w + i) % BYTEPIPE_DATA_BYTES] = src[i];
        __atomic_store_n(&r->w, w + n, __ATOMIC_RELEASE);
        return n;                       /* never fails · never checks fullness */
    }

There is no fullness check. The producer writes modulo the buffer and advances
`w` unconditionally, so once it gets more than 64 KiB ahead of the consumer it
overwrites unread bytes. `bytepipe_push` cannot return 0 for a full ring, which
means the one guard on the caller side --

    /* src/orch/main.c · orch_inbound_push */
    if (bytepipe_push_frame(in_c2p, conn_id, local_port, data, len) == 0) return;

-- only ever catches an oversized frame. A silent `return` that does not cover
the case that happens.

The reader detects the lap and resynchronises without counting it:

    /* bytepipe_pull_frame */
    uint32_t avail = w - *rd;
    if (avail > BYTEPIPE_DATA_BYTES) {          /* producer lapped us */
        *rd = w - BYTEPIPE_DATA_BYTES; avail = BYTEPIPE_DATA_BYTES;
    }

Everything between the old cursor and the new one is gone, and after the jump
the cursor is almost certainly mid-frame. From there two things can happen, and
both were observed:

**Frame lost -- the connection never advances.** `conn=16` in the four-hour run:

    conn=16 ACCEPT from 10.0.2.2:43014
    SSH slot pool full · reusing slot 0 (was conn=9, phase=3, idle=68) for conn=16
    inbound SSH · conn=16 req=0 resp=1109 bytes        the banner went out
    ...
    conn=16 CLOSE rx=1478 tx=1109

`rx=1478` is the client's banner and KEXINIT, counted by TCP. There is no
`inbound SSH · conn=16 req=1438` line anywhere: the bytes arrived and were never
handed to the SSH handler. The connection stayed in `SSH_PHASE_IDSENT` until it
was evicted long afterwards.

**Frame misattributed -- the connection gets bytes it cannot use.** If the
garbage header at the resync point happens to carry a plausible `len`, the
reader delivers it as a frame with whatever `conn_id` those bytes contained.
That is the post-KEX stall recorded below: a client that received something,
could not use it, sent nothing further, and waited.

**Why concurrency is required, which the earlier discriminator showed.** One
session at a time never gets the producer far enough ahead of the consumer.
Three concurrent handshakes push ~1.4 KB KEXINITs plus their replies into the
same ring while net-synth is busy with the others.

**This is the sottrace lesson on a data path.** The forensic ring was fixed in
`ac42371` because it "could not say what it lost". This ring cannot either --
and here a lost record is not missing evidence, it is a broken session.

**The obvious fix does not work, and the reason is the interesting part.**

The plan was: the consumer publishes its read cursor in the ring header
(`r_pub`, a field that has existed since F4 with a comment promising
"SHELL_OUT backpressure" and no code anywhere touching it), and the producer
declines rather than overwrites. That was built, and it broke SSH completely --
`ESTABLISHED` followed by `CLOSE rx=22 tx=0`, the guest never emitting its
banner. Bisected to `include/sotnet/bytepipe_frame.h` alone: `bytepipe.h` with
the same struct change and refusal logic passed 7/7.

`src/root/bytepipe_shm_map.c` says why, in its own words:

    in_c2p (orch -> synth): RW originals -> orch, RO copies -> responder.
    in_p2c (synth -> orch): RW originals -> responder, RO copies -> orch.

**Every ring is read-write for its producer and READ-ONLY for its consumer.**
Making the reader record a lap or publish a cursor is a write to a read-only
mapping, which faults the consumer -- net-synth wedged, and with it every
inbound frame. So `r_pub` is not merely unused: it is **unusable as specified**.
No consumer on any ring can publish into the ring it reads.

That is not an oversight to route around. It is the confinement doing its job:
net-synth is the less trusted side and must not be able to write into orch's
ring. A backpressure scheme that needs the consumer to write the producer's
memory is asking to undo that.

**So the back-channel has to be somewhere the consumer is already allowed to
write.** net-synth owns `in_p2c` read-write (it is the producer there) and orch
maps it read-only. Publishing "how far I have read in_c2p" into the `in_p2c`
header costs nothing, needs no new capability, and both sides already map both
rings. Lap counts can ride the same way. `orch_inbound_push` then consults the
peer ring's cursor instead of the one it is writing into.

Not built yet. What IS built and verified is the half that never needed the
consumer to write anything: `orch_inbound_push` returning whether it accepted,
and the TCP receiver declining to consume a segment it could not hand over --
that lives entirely on orch's side of the boundary.

**One more trap found while building it,** worth recording because it cost a
gate run: `orch_inbound_push` returns 0 when the bytepipe is not yet
initialised, and the first version of the caller read that as "the consumer is
full, retransmit". Every connection arriving during boot then stalled forever
against a ring that did not exist. NOT READY and REFUSED are different answers
and only one of them should make a peer resend.


### The original symptom report, kept



Found by `tools/endurance-singleboot.sh`, not fixed, and characterised here so
the next person does not start from zero.

**Symptom.** A session's TCP connects, the handshake proceeds normally, and then
the client sits until its own timeout. `ssh` reported *"Connection timed out
during banner exchange"* on one of the three, and produced no diagnostic at all
on the other two. Rate: 3 of 150 sessions over a ten-minute window, one at a
time rather than a whole round.

**Where exactly it stops.** The stalled and healthy traces are identical up to
the server's second reply and then diverge in one line:

    stalled conn=55                        healthy conn=151
    inbound SSH conn=55 req=0  resp=1109   inbound SSH conn=151 req=0  resp=1109
    inbound SSH KEX complete               inbound SSH KEX complete
    inbound SSH conn=55 req=66 resp=632    inbound SSH conn=151 req=66 resp=632
    (89.9 s of silence)                    inbound SSH conn=151 req=136 resp=52
    CLOSE rx=1526 tx=1741                  ...reaches a shell

The 89.9 s is measured from the sottrace TSC deltas
(730709512873 − 461508007734 at 2.995 GHz) and equals the harness's own 90 s
client timeout, so the connection stalled rather than the guest dying.

**What the counters say.** `tx=1741` is exactly 1109 + 632: the guest handed
every byte it owed to `tcp_send_data`. `rx=1526` is the client's banner +
KEXINIT + ECDH_INIT and nothing after, so the client never sent its NEWKEYS or
service request — it was waiting, not talking.

**One fact that narrows it.** `[tcp-timer] retx` appears **zero** times in the
whole 49,295-line run. If the server's 632 bytes had been lost on the wire, the
guest would have had unacknowledged data and the retransmit timer — which is
now real-time paced and verified by `tools/tcp-retx-gate.sh` — would have fired.
It never did, which is consistent with a loopback link that does not drop
packets. So the bytes most likely arrived and the client rejected or ignored
them, pointing at **content** rather than delivery.

**The obvious suspect, not yet confirmed.** The session-slot pool is under
constant eviction pressure — 141 evictions across 150 sessions, because slots
are still never freed on connection close (see §2's ζ2 follow-up). A slot reused
underneath a handshake would produce exactly this: a reply computed against
reset state. The `SSH_PHASE_KEXED` misclassification that did this to whole
rounds is fixed; whether a subtler variant survives is the open question.

**The discriminator, run.** One session per round, same harness, same window:
**89 rounds, 89 sessions, zero failures.** Eviction pressure was unchanged --
eighty-nine sessions against an eight-slot pool, so the pool filled and evicted
throughout -- and concurrency was the only variable removed.

    3 sessions/round   150 sessions   3 stalls   (2.0%)
    1 session/round     89 sessions   0 stalls

So it is **not** eviction pressure on its own, and not a per-session bug. It
needs simultaneous handshakes. That rules out the simplest explanations and
points at something shared between connections that are being serviced in the
same window, rather than at the per-connection `ssh_conn_t` state.

**Where to look next.** `ssh_conn_t` is per-slot and so is its `rx`/`pl`
scratch, so the shared surface is narrower than it looks: the inbound framing
path that decides WHICH connection a chunk of bytes belongs to, and the outbound
`out`/`outmax` buffer the emit helpers write into. A frame attributed to the
wrong connection would produce exactly this -- a client that received bytes it
could not use, sent nothing further, and waited.

**Still open, and the evidence since has NOT closed it.**
`tools/ssh-handshake-race-probe.sh` drives ten simultaneous connections against
the eight-slot pool and reproduces corruption on the first burst -- but that is
genuine SATURATION, a different thing: the pool really is full of live sessions,
and it was evicting one to make room. That is now refused instead (see the
MaxStartups path in ssh_slot), and corruption at ten concurrent fell from 6/10
to 1/10.

The 2% stall at THREE concurrent is not explained by that fix. The failing run
logged zero saturation events, because with three live connections against eight
slots the least-recently-used victim is a long-finished session, not a live one.
The changed path never fired at that load.

A 600 s re-run afterwards read **213 sessions, 213 served, 0 failed**, which
against a 2% rate has probability ~1.4% -- so something did improve, and I
cannot say what. Recorded as unexplained rather than fixed. The stall may
reappear; if it does, the trace above is where to start.

## 3c · Path resolution is already unified · the gap is elsewhere

A planned campaign called for "un resolvedor de caminos único, usado por todas
las operaciones". Audited before building it, by walking the call graph of
`src/lucas/` and asking which path-taking syscalls reach
`lucas_resolve_path` / `u7_resolve_at` / `lucas_chdir_resolve`, directly or
through a wrapper:

| | count |
|---|---|
| routed through the resolver | **35** |
| take an fd, not a path | 8 |
| take a path and do not resolve it | 9 |

Thirty-five of thirty-five real path syscalls already share it -- `open`,
`openat`, `stat`, `statx`, `newfstatat`, `access`, `readlink(at)`, `unlink(at)`,
`chdir`, and the whole `handlers_abi.c` set (`mkdir`, `rename`, `chmod`,
`chown`, `symlink`, `link`, `truncate`, `utime`, `mount`, xattr setters …) via
its `abi_path()` / `abi_path_at()` wrappers. The first pass of this audit
reported 41 bypassers because it matched helper names by pattern and missed
those two wrappers; the number above is from a transitive call-graph walk.

**None of the remaining nine is a resolution bug.** `shm_open` / `shm_unlink`
normalise through `build_shm_path`, which is correct -- a POSIX shm name is not
a filesystem path. The other seven do not resolve their path because they never
LOOK at it:

    int64_t lucas_sys_statfs(..., uint64_t path_vaddr, ...) {
        (void)path_vaddr;      /* reports the sotfs graph, whatever was asked */

`statfs`, `utimensat`, `getxattr`, `listxattr`, `removexattr`, `mknod` and
`mknodat` all discard the path and return a fixed answer.

**So the roadmap item is largely done, and what is left is a fidelity gap, not a
semantic one.** The observable consequence is an errno disagreement a visitor
can reach without tooling:

    stat("/does/not/exist")      -> -ENOENT      (correct)
    statfs("/does/not/exist")    -> 0            (should be -ENOENT)
    utimensat(".../nonexistent") -> 0            (should be -ENOENT)

One syscall says a path is absent and the next says it is fine. That belongs in
the fidelity matrix as a measured distance, and the fix is small: resolve, check
existence, return `-ENOENT`, then carry on with the same fixed answer.

Not done here -- an endurance run holds the build.

## 3d · OPEN · sotGuard's burst rule measures a counter and calls it time

Found reading the policy engine, not from a failure -- it cannot fail today,
which is the point.

`include/sotguard/event.h` is explicit about what a timestamp is:

    * `timestamp` is a monotonic counter (per-emit), NOT wall-clock.
    *   The orch can mix in a real clock later by stamping events from
    *   the producer side.

Producers honour it. Every emit site stamps a sequence number:

    ev.timestamp = ++sg_pledge_seq;      /* src/lucas/dispatch.c    */
    ev.timestamp = ++sg_dyn_seq;         /* src/lucas/fault_loop.c  */
    ev.timestamp = ++sg_privop_seq;      /* src/lucas/handlers_abi.c */

`src/sotguard/policy_engine.c` then reads it as nanoseconds:

    case SG_EV_FS_WRITE: {
        uint64_t now = ev->timestamp;
        if (ctx->last_write_ts != 0 &&
            (now - ctx->last_write_ts) < SG_BURST_WINDOW_NS) {   /* 1_000_000 */

Between two consecutive writes the difference is 1, or a handful. Always under
a million. **The time window never excludes anything**, so SG_RULE_BURST_WRITES
degenerates from "more than ten writes inside a millisecond" into "more than ten
writes by this pid, at any spacing". A process writing ten files over an hour
trips the same rule as a ransomware loop.

Same family as two bugs already fixed today: `tcp_now_ms()` counting gated calls
and calling them milliseconds, and a TSC rate hardcoded at 2.5 GHz on a 2.995
GHz host. The shape is always a number named after time that was never measured
against a clock.

**Why nothing has broken.** `src/orch/sotguard_pump.c` is Phase 3 and says so:
verdicts are logged and never acted on; tier promotion still happens inline at
the old trigger sites. A rule that fires wrongly currently produces a log line.

**A second defect in the same place, this one already documented in the pump's
own header:** it re-reads the tail of the ring every tick with no cursor, so the
same write event is replayed across ticks and inflates the very same burst
counter. The header calls this acceptable for Phase 3 -- correctly, for the same
reason.

**Both are Phase 4 blockers, not Phase 4 cleanups.** The moment a verdict drives
promotion, "a rule that fires wrongly" becomes a sotbox pushed to Tier-2 for a
burst that did not happen. Whoever wires that will be thinking about promotion,
not about cursors and units, which is exactly why this is written down here.

Fix, when the build is free: stamp `timestamp` from `lucas_now_monotonic` at the
producer side (the header already anticipates this: "the orch can mix in a real
clock later"), and give the pump a cursor over the bus's monotonic `g_total`.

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
