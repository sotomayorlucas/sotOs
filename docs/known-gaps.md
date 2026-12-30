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
  elsewhere (`src/lucas/backends_shm.c:24`, since removed; `src/sto/registry.c:138`,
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

## 3b · FIXED · sessions stalled because eviction was silent

> **CORRECTION, 2026-08-25.** The root cause recorded below -- silent frame loss
> on the inbound ring -- **was wrong**, and the way it was wrong is worth more
> than the fix.
>
> The ring analysis is correct as far as it goes: `bytepipe_push` has no
> fullness check, the reader resynchronises without counting, and every ring is
> read-only for its consumer so the obvious backpressure scheme is unbuildable.
> All of that still holds and is still worth fixing. It simply was not what was
> stalling sessions.
>
> Both conclusions came from the same four-hour run, and the difference between
> them is that one was **argued** and the other was **counted**. The ring was
> read as guilty because it *could* lose frames and a session *did* stall; no
> instrumentation ever put a number on either side. So the ring was instrumented
> (`bytepipe_note_peer_loss`, a refusal counter) and 2400 sessions were run:
>
>     refused=0 · peer lost=0/0B          the ring lost nothing at all
>
> with the stalls still happening. And the eviction log partitions perfectly:
>
>     1868 evictions with an identifiable victim
>       1863 at phase=AUTH          ->  0 stalls
>          5 at phase=IDSENT/KEXED  ->  5 stalls, ALL of them
>
> The set of connections evicted mid-handshake and the set of connections that
> greeted and never reached a shell are the same set. Not a correlation with a
> residue -- the same five.
>
> **What was actually broken.** An eviction reinitialised the victim's slot and
> told nobody. The victim kept an accepted socket; when its next flight arrived
> the server treated it as a new connection and re-greeted, so the peer read
> "SSH-" as a packet length (0x5353482D = 1397966893) inside what it believed
> was a cipher stream. The two refusal paths were the same shape: accepted, then
> never spoken to again.
>
> **Three fixes were measured before the right one.** Choosing the victim more
> carefully cannot work, and this is the part worth remembering:
>
>     sin guarda          : 5 desalojos en phase=1 · 24/24 servidas
>     guarda de fase      : 0 desalojos tempranos  · 12/24 servidas
>     fase + cota de edad : 4 desalojos en idle=129 · 13/24 servidas
>
> Protecting a mid-handshake connection makes a stuck one immortal, and eight
> deliberately-stuck sockets then shut SSH off entirely -- a denial of service
> costing the attacker eight lines of plaintext. Bounding the protection by age
> does not rescue it: the holders age past the bound and are evicted anyway, so
> the DoS is paid for and the eviction happens regardless. With a fixed pool,
> choosing *who* gets a slot is a choice between corrupting the old connection
> and refusing the new one. Both are failures; the question was wrong.
>
> **The fix** (`94827ff`) leaves the least-recently-used ladder alone -- it
> serves everyone -- and makes every "no" the pool says end in a TCP close:
> `BYTEPIPE_PORT_CONN_CLOSE` on `in_p2c`, which orch turns into an orderly FIN.
> A real sshd closes the newcomer at MaxStartups and the stalled handshake at
> LoginGraceTime; accept-and-never-speak-again is a state it never produces, so
> this was a tell as well as a bug.
>
> **The gate changed with it.** It used to assert the proxy (no mid-handshake
> evictions) and now asserts the harm, measured at the client: no probe receives
> a second `SSH-2.0` on a connection it had already started, and a probe that
> loses its slot receives an EOF. For the probes to see any of that they have to
> age **and then speak** -- it is the late flight that meets the reinitialised
> slot. Probes that stayed quiet forever could never draw the second banner,
> which is why the earlier gate could only ever read the server's own log.
>
> The ring hazard below is not closed. It is relabelled: a latent fault that has
> not yet been observed to fire, rather than a diagnosis.

**Root cause found 2026-08-24** -- *superseded, see the correction above.* The
~2% of SSH sessions that fail under concurrency were read as losing inbound
frames on the orch -> net-synth request ring. The ring is lossy by construction
and says nothing when it loses.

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

## 3d · CLOSED (H5) · sotGuard's burst rule measured a counter and called it time

> Fixed since: the rule reads the clock and the pump runs while the attacker is served. See H5 in
> `docs/hardening.md` and `tools/sotguard-burst-gate.py`. What follows is how it was found.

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

## 5 · the capability graph, and the places it did not say what we said it said

**Status: 5a-5n all FIXED** (5i is cosmetic). The count in the old title was
eight; it is fourteen now, and the four that were not in the original list --
5e's three unbadged holders, and 5m -- were found by the audit rule below
rather than by re-reading the same list.

> **Audit rule for everything in this section.** Every claim about capabilities
> must name the kernel configuration and the compiled branch that implements it.
>
> This is not pedantry; it is the failure that already happened here. §5c
> prescribed minting the sotbox's fault endpoint `seL4_CanWrite`, and
> `validFaultHandler()` in `external/kernel/src/object/tcb.c` appears to confirm
> it. That function lives inside `#ifdef CONFIG_KERNEL_MCS` and **this build is
> non-MCS**, so it is not compiled at all — the branch that runs is the `#else`
> in `faulthandler.c`, and it rejects a Write-only endpoint. Following the
> prescription would have killed every sotbox on its first syscall.
>
> Uncompiled code is documentation, and it is the most convincing kind of false
> documentation there is: it is written in the implementation language, it sits
> in the right file, and it says exactly what you were hoping to read.
>
> **A second failure mode of the same shape, added after §5e's second pass.** The
> "still open" list there was assembled by auditing the `BADGE_*` **macros**, and
> it concluded the remainder was hygiene rather than bypasses. Auditing every
> **mint of the endpoint** instead found three more holders the macro list never
> mentioned, each with full authority over orch's dispatcher. A macro list is
> documentation too. Enumerate the operations that create authority, not the
> names that describe it.
>
> **What "the compiled branch" means for the claims below.** All of §5 is
> measured on the non-MCS x86_64 build (`CONFIG_KERNEL_MCS` disabled,
> `CONFIG_SEL4UTILS_CSPACE_SIZE_BITS=12`) on the working branch, booted under
> KVM. Three of the section's conclusions depend on kernel behaviour that is
> configuration- and architecture-specific, and each names its source: an IPC cap
> transfer creates a sibling because `isCapRevocable` is false for a frame cap
> (§5f); `doNBRecvFailedTransfer` clears only the badge register
> (`kernel/src/kernel/thread.c:300`, §5e); and `seL4_NBRecv` writes MR0..MR3
> unconditionally on x86_64
> (`libsel4/sel4_arch_include/x86_64/sel4/sel4_arch/syscalls.h:158`, §5e). On a
> different architecture the third is a different fact.
>
> A second lesson from the same item, worth stating because it is easy to invert:
> **least privilege is not minimising bits, it is keeping exactly the rights the
> protocol needs to exist.** `GrantReply` on that endpoint is not surplus
> authority; it is the half of the contract by which the kernel can establish the
> reply path. `Write` alone is not a stricter fault endpoint — it is an
> operationally invalid one.

Produced by a systematic inventory of every cross-process capability delegation
in the tree (four passes: shared memory, endpoints/badges, device authority, and
what a sotbox actually holds — 116 grant sites). Every item below was then
re-verified by hand against the source; none is a machine's unchecked claim.

The motivation is §3b. That bug was found by *breaking* a rule that existed only
as a comment in one file: **every shared ring is RW for its producer and RO for
its consumer**. That rule is structural load for the confinement argument, and
until now the only way to know it was to have read `bytepipe_shm_map.c`.

### 5.0 · The good news first — the rule holds

All 448 shared frames (256 procd + 192 bytepipe) follow producer-RW /
consumer-RO, and no shared frame in `src/root/` is mapped `seL4_AllRights`.
Stronger than that, and worth writing down because a refactor could silently
lose it: **no child holds a frame cap at all.** Both mappings are installed by
root, from root's own CSpace, against the child's PD cap
(`bytepipe_shm_map.c:75`, `procd_shm_map.c:70` and `:86`). The RO side cannot
re-map, cannot unmap, cannot upgrade rights, cannot pass the region on. The
read-only-ness is enforced twice: by the PTE *and* by the absence of any cap to
re-derive from.

Cross-process delegation happens in exactly three files — `src/root/main.c`,
`src/root/bootstrap.c`, `src/orch/spawn_native.c` — plus two direct foreign-CNode
writes (`src/lucas/client_setup.c:92`, `src/orch/fork.c:1017`). Any new file in
either set is a new authority edge.

### 5a · FIXED · the full-range IOPort cap was re-delegated one hop past orch

**Landed on the second attempt, after the thing that blocked the first turned out
not to be about I/O ports at all.**

The port space is now cut into five disjoint caps — `0x0000-0x03F7`, `0x03F8`,
`0x03F9-0x03FC`, `0x03FD`, `0x03FE-0xFFFF`. Orch receives all five and routes
each access through `orch_io_cap_for_port(port)`; there is deliberately no "the
IOPort cap" any more, so a port orch was never given resolves to 0 and the access
fails at the call site instead of succeeding quietly. The old shape could not
express "not allowed" at all. A child receives exactly two.

```
EMITE    · los 5 rangos disjuntos
DOS      · sotOs-shell recibe exactamente 2 puertos
CERO     · ningún otro binario nativo recibe puertos
DENIEGA  · 6/6 sondas negativas rechazadas
FUNCIONA · la consola respondió · leer 0x3FD y 0x3F8 sigue andando
```

The quantitative invariant is printed as a number on purpose: *"the shell still
works"* is compatible with handing it 65536 ports, which is how the old grant
survived so long. A regression shows up as `ports=65536`.

**What actually blocked it, and what fixed it.** The first attempt bricked the
boot: orch's arena died on its *first* retype with `err=8` (`DeleteFirst`)
against a 32 MiB untyped it believed pristine, and the abort surfaced inside a
sotbox spawn, ten screens from the cause. Three placements of the issuing code
were tried and all failed — after the delegation, before it, and issuing straight
into orch's CSpace at zero cost to root.

The cause is structural and has nothing to do with ports: **a delegated untyped
can arrive with children.** Root copies it while it is pristine —
`seL4_CNode_Copy` checks `ensureNoChildren` at *copy* time — and root's allocman
may retype out of it afterwards to grow its own CSpace. Five extra IOPort caps
shifted root's allocation pattern just enough to make that happen.

So the fix was to make it observable. `orch_bootstrap_init` now probes each arena
untyped before trusting it: retype one 4 KiB frame at offset 0, delete it again.
That is exactly the operation that fails, so it cannot pass at boot and fail
later for the same reason. A poisoned untyped is named and excluded rather than
being fatal:

```
[orch] ARENA UNTYPED POISONED · ut=23 szbits=25 err=8 · it already has children · EXCLUDED
[orch] arena pool ready · 7 arenas free
```

With that, the boot survives and 5a lands. **The cost is real and is not hidden:
the pool comes up with 7 arenas instead of 8**, so sotbox teardown capacity is
reduced by one. The probe contains the hazard; it does not remove it. Root
retyping from memory it has already delegated is still a live defect, now with a
name and a boot-time line instead of a crash somewhere else.

Measured after: smoke `PASS=29 MISSING=24`, unchanged modulo the documented flake
set, and both capability gates pass.

#### CORRECTION · the untyped was never poisoned; orch's own free_start was wrong

Everything above about `err=8` is a **plausible hypothesis that the measurement
later refuted**, and it is left in place because the shape of the mistake matters
more than the conclusion. `seL4_DeleteFirst` has two causes at a retype, and the
text above asserts one of them without having established it.

The kernel had been naming the other one, in the same boot, one line above the
probe's verdict:

```
<<seL4(CPU 0) [decodeUntypedInvocation/165 ... "sotOs-lucas-orch"]:
    Untyped Retype: Slot #52 in destination window non-empty.>>
[orch] ARENA UNTYPED POISONED · ut=23 szbits=25 err=8 · it already has children · EXCLUDED
```

The *untyped* was fine. The *destination cslot* was occupied, because orch's
`free_start` was three slots short — and that traces to §5m: the BOOTSTRAP
message was truncated, so three of the slots root reports filling arrived as
zero and never entered the maximum that `free_start` is computed from.

Two things changed. The transport is fixed in §5m, and the probe no longer
asserts a cause it has not established: it retries into the next few slots of the
arena's own reserved range, which discriminates the two cases directly. If a
later slot takes the retype, the untyped is healthy and the cslot window is
dirty — a different fault with a different owner:

```
[orch] ARENA CSLOT WINDOW DIRTY · ut=23 is HEALTHY but slot(s) 52..54 already
       hold a cap · someone filled orch's CSpace above free_start · EXCLUDED
```

Measured on the repaired boot: `[arena] pool+ ut=23` reappears and the pool comes
up with **8 arenas, not 7**. The "cost is real and is not hidden" paragraph above
was describing a cost that did not exist — a healthy 32 MiB block excluded on a
diagnosis nothing supported. Both lines are reachable now, and the mutant in §5m
is what proves the second one.

The original finding follows.

> **First attempt, kept for the reasoning.**
> The narrowing was implemented, measured working, and then backed out because it
> broke the boot in a way that is *not* about I/O ports. What follows is what a
> second attempt needs to know, so it does not rediscover any of it.
>
> **Fe de erratas (plano de gestión, Fase 2).** Los dos «hechos del kernel» de abajo son del kernel anterior. **sotKernel sí estrecha un cap de IOPort
> por derivación** (`SOT_OBJ_IOPORT_MINT`, que rechaza ensancharlo) y **no exige rangos disjuntos**. Medido: `orch_spawn_mgmtd` estrecha el fragmento
> `lo` a `0x2E8–0x2EF` y el kernel le niega los 12 puertos ajenos que `mgmtd` prueba al arrancar. Lo demás de esta nota se conserva por el razonamiento.
>
> **Two kernel facts fix the shape of any solution.** An IOPort cap cannot be
> narrowed: seL4 has no derivation that shrinks its `[first,last]`, and mint
> keeps the range — so every narrow cap must be born from
> `seL4_X86_IOPortControl_Issue`, and `IOPortControl` lives only in root. Orch
> could not have handed a child anything smaller even in principle. And the
> ranges must be **disjoint**: `decodeX86PortControlInvocation` calls
> `isIOPortRangeFree()` and returns `seL4_RevokeFirst` if any port in the request
> is already issued. Measured: issuing `0x3F8` while a full-range cap was live
> failed with `err=9`. So the child's two ports have to be cut *out* of orch's
> authority, not duplicated from inside it.
>
> That gives five fragments: `0x0000-0x03F7`, `0x03F8`, `0x03F9-0x03FC`,
> `0x03FD`, `0x03FE-0xFFFF`. Orch gets all five (it drives the UART itself in
> `serial_aux.c` and `handlers_fs.c`, as well as PCI config, the virtio BARs and
> ACPI); a child gets exactly two. Two rather than the `0x3F8-0x3FD` interval
> containing them, because the four addresses between are IER/IIR/LCR/MCR and an
> LCR write flips DLAB and turns `0x3F8` into the baud divisor — the minimal
> interval containing two ports is not the minimal authority over two ports.
>
> **It worked, on its own terms.** On a booting image:
>
> ```
> io-authority ports=2                             (sotOs-shell)
> io-authority ports=0                             (sotOs-sto)
> io-authority selftest · denied=6 allowed=0 of 6
> ```
>
> All six negative probes rejected, including `0x3FD` through the *data* cap —
> the one that distinguishes two ports from the six-port interval. The probes are
> safe because `ensurePortOperationAllowed` rejects before `invokeX86PortIn`, so
> an out-of-range access never touches the bus.
>
> **What blocked it is root's untyped accounting, not the ports.** On a full boot,
> orch's arena dies on its *first* retype with `err=8` (`DeleteFirst`) against a
> 32 MiB untyped it believes pristine, and the abort surfaces inside a sotbox
> spawn — ten screens from the cause. Bisected: `a5a061c` boots clean (1475 lines,
> demo complete); everything after it aborts. Three placements were tried:
>
> - **After the untyped delegation** — root's allocman grows its CSpace out of an
>   untyped it has *already* copied to orch. Nothing complains, because
>   `seL4_CNode_Copy` checks `ensureNoChildren` at copy time and the child appears
>   afterwards.
> - **Before the delegation** — root dies earlier still, with
>   `VSPACE RECURSION ON MALLOC`.
> - **Issuing straight into orch's CSpace** (zero root slots, zero root
>   allocation, building the destination path from `orch_proc.cspace.cptr` /
>   `cspace_next_free` / `cspace_size`) — still aborts, which says the trigger is
>   *not* perturbation of root's allocator and that a piece is still missing.
>
> Root is genuinely tight, and the tree already says so: the procd SHM block in
> `root/main.c` has to run "while the allocman pool is fresh and before untyped
> delegation". A second attempt should probably start by making that fragility
> observable — a delegated untyped that later acquires a child in root is
> detectable at delegation time and currently is not — rather than by moving the
> I/O code around again.
>
> `tools/io-authority-gate.sh` is kept and is not speculative: it asserts the
> quantitative invariant (`ports=2`, not "the shell still works") and the negative
> probes, and both were validated against an implementation that existed and ran.


Root issues ports `0x0000-0xFFFF` (`src/root/main.c:660-662`) and copies it —
a copy, not a mint: no narrowing, no badge — into orch at `:668`. The over-grant
is acknowledged in the TODO at `root/main.c:640-642`.

`src/orch/spawn_native.c:182-195` then copies that cap into **every** natively
spawned child, with no per-binary gate. The comment says it is so sotShell can
poll the UART; sotShell's actual need is two ports, `0x3F8` and `0x3FD`
(`src/sotshell/main.c:133,:135`). `sotOs-sto` gets it too and never reads
`argv[2]` — a silent, unintended holder.

What 65536 ports reaches: `0xCF8/0xCFC` (all PCI config space — every BAR, every
bus-master bit, so DMA reprogramming of both virtio-net devices and the
virtio-gpu); `0x604`/`0xB004` (ACPI PM1a_CNT — S5 poweroff of the machine);
`0x40-0x43` (the i8254 root programmed to ~100 Hz, which orch's lwIP egress pump
blocks on); `0x60/0x64`, `0x70/0x71`, `0x92`.

Contrast `orch_spawn_bench`, whose header states "No IO/sotinit/sotcron caps"
(`spawn_native.c:288`) — so the narrow form already exists.

### 5b · FIXED · net-synth held an untested badge on orch's main dispatcher

> **Fixed and measured.** The badge moved from a private `#define` in root's
> `main.c` to `include/orch/proto.h` — the reason nothing compared it is that
> nothing else could *name* it — and orch's dispatcher now gates it to
> `{ORCH_OP_SYNTH_RESPONSE, ORCH_OP_ENTROPY_REQUEST}`.
>
> | check | result |
> |---|---|
> | builds | `build exit=0` |
> | `just badge` (static) | PASS · and fails on all three counts against the parent commit |
> | whitelist vs. what synth sends | derived independently from net-synth's five call sites — the sets match exactly |
> | `BADGE-DENY` over a live boot with SSH + CPython | **0** — no false positive |
>
> The whitelist was derived from net-synth's call sites, not from root's
> comment. That mattered: net-synth *names* six `ORCH_OP_*`, and gating on two
> without checking would have broken SSH on the first boot. The other four it
> receives.
>
> **Not proven:** that the deny branch refuses at run time. Exercising it needs
> a net-synth built to send a forbidden op, i.e. a throwaway image. What is
> proven is the half that could break the product — zero false positives — and
> that the whitelist is complete by construction.


The component an attacker reaches first, and the least trusted long-lived
process in the system, holds a `seL4_AllRights` cap to orch's main listen
endpoint, badged `BADGE_SYNTH_RESPONSE_TO_ORCH` `0xA007`
(`src/root/main.c:824-826`).

**Nothing compares that badge.** `grep -rn '0xA007|BADGE_SYNTH_RESPONSE_TO_ORCH'
src/ include/` returns four hits, all in `root/main.c` — definition, two
comments, and the mint. There is no receiver. The single badge test in orch's
whole dispatcher is `if (badge == 0xA005)` at `src/orch/main.c:4401`, inside
`ORCH_OP_PROMOTE_TIER` only.

The cap was intended for two operations (`ORCH_OP_SYNTH_RESPONSE`,
`ORCH_OP_ENTROPY_REQUEST`). In fact it reaches all 37 op labels between
`main.c:3676` and `:5927`, including `ORCH_OP_SPAWN_NATIVE` (`:4436-4485`),
`ORCH_OP_SHUTDOWN` (`:5858`), `ORCH_OP_AUDIT_APPEND` and `SOTFS_OP_WAL_LOG`
(`:5927` — forge or flood the rings sotShell and anomaly read).

**5a and 5b compose.** `ORCH_OP_SPAWN_NATIVE` runs an arbitrary binstore binary
*and hands it the full-range IOPort cap*. One untested badge on the
attacker-facing side is therefore two hops from PCI config space. Neither half
is dangerous alone; together they are the shortest path in the graph.

### 5c · FIXED · the sotbox's one cap was AllRights, and the flag that made it inert was fail-open

**The fix this section prescribed would have bricked every sotbox.** It read
"two independent one-line fixes: mint `seL4_CanWrite`, and make all three sites
fail closed." The second half was right. The first would have killed each box on
its first syscall, and it is worth reading why before the original text below.

This build is **non-MCS** (`CONFIG_KERNEL_MCS` disabled in
`build/kernel/gen_config/`), so fault delivery goes through the `#else` branch of
`external/kernel/src/kernel/faulthandler.c`, which requires:

```c
capCanSend(cap) && (capCanGrant(cap) || capCanGrantReply(cap))
```

and on the else falls to `EXCEPTION_FAULT` → `handleDoubleFault` — the thread
dies. A sotbox runs *entirely* through faults, since `seL4_TCBFlag_linuxABI`
routes every syscall to `handleUnknownSyscall`. A Write-only fault EP is not a
narrower capability, it is a dead one.

(The `validFaultHandler` helper that states the same rule lives inside
`#ifdef CONFIG_KERNEL_MCS` and is not even compiled here — which is presumably
how the wrong prescription got written: the MCS-side reading looks the same until
you check which branch this build takes.)

The landed narrowing is **`seL4_CapRights_new(1, 0, 0, 1)`** — Write +
GrantReply. It removes **Read** (so a holder cannot dequeue another sotbox's
fault IPC) and **Grant** (so it cannot transfer caps, and the `canGrant` the
kernel forwards *into* the fault IPC is cleared too), which are precisely the two
dangers named below. All three `SetFlags` sites now fail closed: `client_setup.c`
returns the error, `lucas/threading.c` frees the TCB and IPC frame exactly as its
neighbouring Resume-failure path does, and `orch/fork.c` jumps to `fail_child` —
a vfork child shares the parent's PML4, so an uncontained one is a thread that
can invoke caps inside the parent's address space.

Measured: the smoke suite is unchanged at 28/53, and the only name that moved
between runs is inside the documented flake set. Boxes boot and run with Read and
Grant gone.

**But the suite only shows the absence of a broad regression, not the security
property.** `tools/sotbox-cap-gate.sh` shows the property, and it does it with a
mutant, because a gate that boots the box and sees sotboxes running proves the
system works — not that the narrowing is what makes it work:

```
SANO     · LISTEN ok · 53 syscalls despachadas · 0 double-faults
MUTANTE  · 1 double-fault · Caught cap fault in send phase at address 0x1
CIERRA   · REFUSING to start the sotbox uncontained
```

`0x1` is `CLIENT_FAULT_EP_SLOT`: the kernel tried to deliver the fault to that
slot and the cap did not qualify as a fault handler. The mechanism is confirmed
at kernel level, not inferred.

**The mutant still reached `N2 inbound LISTEN`.** orch is not a sotbox, so the
box "boots" while every sotbox inside it dies. Any gate asserting only LISTEN
would have stayed green with containment broken — which is the whole reason the
mutant leg exists.

The three fail-closed branches needed an injector too (`-DSotOsSetFlagsFailNth`):
`SetFlags` does not fail on a healthy kernel, so without one they are code nobody
has ever run. And the flag is now installed in exactly one place —
`include/lucas/linuxabi_flag.h` — because a property that must hold at three
sites and is stated at none is a property that will hold at two after the next
refactor.

Checked, because moving a fail-open one layer up is the same defect relocated:
all three callers of `lucas_client_setup` abort (`return -1`, `goto fail_child`,
`goto fail`), and the two `goto` paths revoke the arena, whose `seL4_CNode_Revoke`
deletes the retyped children — the CNode, TCB and IPC frame that `client_setup`
had allocated.

One stale reference in the original text: the third `SetFlags` site is
`src/lucas/threading.c`, not `src/orch/threading.c` — that file does not exist.

The original finding follows.



A sotbox's CSpace is 16 slots wide, guarded so nothing above CPtr 15 resolves,
and holds exactly one cap: the fault endpoint in slot 1
(`src/lucas/client_setup.c:19-20`, `:92-100`, `:140-141`). That much is tight.

But the mint at `client_setup.c:50-52` narrows *nothing* — it applies a badge
and keeps `seL4_AllRights`, and the copy into the guest CNode passes
`seL4_AllRights` again. On an endpoint that is Write|Read|Grant|GrantReply.
Read rights on an EP that services **every** sotbox means a holder could dequeue
another sotbox's fault IPC; Grant means it could transfer caps across it.
`seL4_CanWrite` alone is sufficient for the fault protocol.

The cap is inert only because `seL4_TCBFlag_linuxABI` routes every syscall of
that thread to `handleUnknownSyscall` before any cap invocation can happen
(kernel gate: `external/kernel/src/arch/x86/c_traps.c:174-178`). All three sites
that set the flag **print a warning and continue to the Resume**:

    client_setup.c:180-181    threading.c:715-716    fork.c:1057-1058

A SetFlags failure therefore resumes a thread that can genuinely invoke an
AllRights cap on the shared fault EP. Two independent one-line fixes: mint
`seL4_CanWrite`, and make all three sites fail closed.

### 5d · FIXED · a vfork child, on _exit, frees its PARENT's live reservation list

> **Guard in place and firing.** `sotbox_destroy` frees the reservation list
> only when it owns it (`client_vspace_abs.data == &client_vspace_data`), and
> logs when it declines. Measured over one boot driving 8 `os.posix_spawn`
> calls to a path that cannot exist: **8 `VFORK-RESUME`, 8 teardowns declined**;
> the unpatched image, same probe, 0 declines. The path is exercised 8/8 and the
> guard sees it 8/8.
>
> **What the fix prevents — the mechanism, which the original write-up
> understated.** This is a real use-after-free of orch's heap, not merely lost
> bookkeeping. `reservation_t` is `{ void *res; }` — a pointer to a *malloced*
> `sel4utils_res_t` — and `lucas_lazy_region_t` stores one
> (`src/lucas/state.h:327`, `.res` "the span reservation (for new_pages)").
> `orch_free_client_reservations` `free()`s exactly those nodes. The lazy
> fault-in path then hands the stored copy straight to
> `vspace_new_pages_at_vaddr` — `handlers_mem.c:199`, `:574`, `:955` — which
> dereferences it. Freed orch heap, dereferenced on a guest page fault.
>
> **The pre-fix harm was NOT reproduced live, and here is exactly why.** Three
> findings, each verified, that together make it unreachable from CPython:
>
> 1. **Anonymous `mmap` in sotOs is eager.** `sys_mmap` does
>    `vspace_reserve_range_at` immediately followed by `vspace_new_pages_at_vaddr`
>    for every page (`handlers_mem.c:977-990`). It registers no lazy region, so
>    no `lucas_lazy_region_t.res` is ever stored. **Lazy regions are file-backed
>    only** (`lucas_lazy_register`, `handlers_mem.c:103`, and the `<64 KiB` eager
>    threshold noted at `:920`).
> 2. **`mmap.mmap()` does not work in the guest at all** — see §5j.
> 3. The guest CPython is a **static** musl build, so it has no lazily mapped
>    `.so` spans of its own to fault into.
>
> Reaching the pre-fix crash therefore needs a *dynamically linked* guest binary
> that vforks — not a python one-liner. The guard is correct and firing either
> way, and it cannot regress anything: it only ever declines to free a list it
> does not own.
>
> **One thing worth more than the fix.** The guard's diagnostic prints
> `vfork_parent_slot1` and it reads **0**, because
> `sotbox_vfork_resume_parent` zeroes it for idempotency *before* teardown runs.
> The ownership test is unaffected — it compares the pointer, not the flag — but
> the obvious way to write this guard, `if (st->vfork_parent_slot1 != 0)`, would
> have been a silent no-op. **That flag is not usable at teardown time.**


Reachable from an unmodified guest binary. Chain, verified end to end:

1. `vfork` shallow-copies the parent state (`src/orch/fork.c:881`) and
   deliberately keeps the vspace shared (`:890-900`, the comment says so). The
   pointer `child->client_vspace_abs.data` still aims at
   `&parent->client_vspace_data` — the binding is made once, on the parent, at
   `src/lucas/lucas_l1.c:64`. Only the *regular* fork path memsets it
   (`fork.c:434`).
2. The child nonetheless acquires its own arena (`fork.c:960-982`) and inherits
   `seL4_objects_owned == 1`, so **neither** early-out in `sotbox_destroy`
   fires (`sotbox_table.c:274`, `:280`).
3. `_exit` without execve → `handlers_proc.c:152-153` resumes the parent →
   `fault_loop.c:327` calls `sotbox_destroy(slot)` →
   `sotbox_table.c:405-408` calls `orch_free_client_reservations`
   (`fork.c:275-288`), which `free()`s every malloced node and NULLs
   `reservation_head` — **on the parent, which is now RUNNING again.**

The execve path is safe and shows the fix: `execve.c:1239` correctly guards the
reclaim with `vfork_parent_slot1 == 0`, then memsets `client_vspace_abs` /
`_data` at `:1248-1249`, so the child stops aliasing before it can ever be torn
down. The `_exit` path needs the same memset — arguably inside
`sotbox_vfork_resume_parent`, which is the one chokepoint both paths cross.

That this is reachable is not hypothetical: `fault_loop.c`'s own comment names
the case — "exec failed → glibc spawn helper _exit()s". That is `posix_spawn`
with a bad path, from any shell.

### 5e · FIXED · badges were not principals, and three holders were root

`BADGE_ANOMALY_OP_SET_TIER` `0xA009` is minted into **both** anomaly
(`root/main.c:724`) and orch (`:928`) — deliberately, per the comment at
`:925-927`. procd's tier check (`src/procd/handlers_lifecycle.c:901`, `:1067` —
the only badge-based authorisation decisions in the system) therefore cannot
tell which process is asking. It degrades to "someone who was given the badge".

Worse, two holders own both a badged and an unbadged cap to the same endpoint:
anomaly → orch's EP at `:707` (badged `0xA005`) and again at `:743` (unbadged);
orch → procd's EP at `:906` (unbadged) and again at `:928` (badged `0xA009`).
**A holder of both chooses which badge the receiver sees**, so any badge test on
those endpoints is bypassable by picking the other cap. And anomaly's unbadged
cap is indistinguishable from root's own original (`bootstrap.c:164`), so orch
can never tell a root command from an anomaly one.

Of seven `BADGE_*` macros, one is applied and tested. Two are never applied at
all (`BADGE_ORCH_ANOMALY_EVENT` `0xA004`, `BADGE_ORCH_SYNTH_EVENT` `0xA006`) —
and `include/orch/proto.h:203` documents a field as badged that is not.
Three are applied and never compared (`0xA007`, `0xC0FFEE`, and
`BADGE_PROCD_EVENT` `0xA008`, which orch only tests for `!= 0`).

**Fixed: the badge now names a principal, and one principal holds one cap.**

The name was the tell. `BADGE_ANOMALY_OP_SET_TIER` named an *operation*, and an
operation-named badge invites being minted wherever that operation is needed —
which is exactly what happened. It is now two values that name *callers*,
`BADGE_PRINCIPAL_ANOMALY` (0xA009, unchanged so anomaly's wire is untouched) and
`BADGE_PRINCIPAL_ORCH` (0xA00A).

Three concrete changes:

- **orch's two caps to procd's listen EP collapse into one**, badged as ORCH. It
  can no longer choose which identity to present, because it holds nothing else
  to present.
- **anomaly's two caps to orch's listen EP collapse into one**, the badged
  callback cap. The separate unbadged WAL cap existed on the argument that the
  WAL op routes on the message label so a badge was unnecessary — true about
  routing, beside the point about identity. As a side effect anomaly's calls are
  no longer indistinguishable from root's own unbadged original.
- **procd authorises against an explicit list**, `principal_may_set_tier()`,
  and names the caller in the rejection line.

The gate also stops asserting something false. Its comment said "anomaly calls
this… any other badge is rejected"; orch has been calling `OP_SET_TIER` all along
through `lucas_set_tier → orch_procd_set_tier`, and passed only because it held
anomaly's badge. The check was not identifying anyone — it was checking that the
caller had been given *a* badge. Now both callers are named, and a third cannot
appear by acquiring one.

Measured: `badge=0xa00a` on the wire from orch, `OP_SET_TIER rc=0` ×5 with 6 tier
transitions, zero rejections, anomaly's WAL path still working, suite unchanged
at 29/53 with the same failing set.

**The "still open" list was wrong, and the way it was wrong is the lesson.**

It read: *"Still open — hygiene, not bypasses… none of these is an authorisation
decision today, so none is bypassable."* That was written by auditing the
`BADGE_*` **macros**. Auditing every **mint of the endpoint** instead finds three
more holders the macro list never mentions:

```
root/main.c:1123  procd    ← orch listen EP, seL4_AllRights, 0 /* unbadged */
root/main.c:1259  sotinit  ← orch listen EP, seL4_AllRights, 0 /* unbadged */
root/main.c:1341  sotcron  ← orch listen EP, seL4_AllRights, 0 /* unbadged */
```

All three carried the same justification the section had already rejected once —
*"unbadged · op label routes the call"*, true about routing and beside the point
about identity. Unbadged made each **indistinguishable from root's own
original**, the most privileged cap in the system, so each could reach every op
in orch's dispatcher including `ORCH_OP_SHUTDOWN` and `ORCH_OP_SPAWN_NATIVE`
(which hands the spawned binary IOPort caps, §5a). Those are bypasses, not
hygiene. And two of the three hold that authority for a path that never runs:
sotinit's audit emit has one rare caller, and sotcron's own scan path documents
that it *cannot* use the cap (`sotfs_scan.c:90`) and prints locally instead.

**The rule is positive now.** `orch_principal_may(badge, op)` — one line per
principal, the same shape as procd's `principal_may_set_tier()`. A caller not
named is refused, by name. The old single negative rule for net-synth is
preserved inside it.

| principal | badge | may ask |
|---|---|---|
| root | `0xA00F` | everything — it hands out every other cap here |
| anomaly | `0xA005` | `SOTFS_OP_WAL_LOG` |
| net-synth | `0xA007` | `SYNTH_RESPONSE`, `ENTROPY_REQUEST` |
| procd | `0xA00C` | `SOTFS_OP_WAL_LOG` |
| sotinit | `0xA00D` | `AUDIT_APPEND` |
| sotcron | `0xA00E` | `AUDIT_APPEND` |

The table was not written from the call sites alone. A `PRINCIPAL-OBS` line
announces each distinct `(badge, op)` the first time it is seen, so the set is
*measured*; a table built from what the code looks like it does is how the
original finding got here. Measured after: every message carries a named
principal, **zero refusals**, boot healthy.

#### Two more things fell out, and neither was about badges

**sotinit and sotcron would have HUNG on their first audit event.** Both sent
`seL4_MessageInfo_new(0, …)` — label 0, op in MR0 — and orch's dispatcher reads
the label, where 0 meant "the NBRecv found nothing". The Call would have been
consumed by the idle branch and never answered. Not a lost event: a permanent
hang, invisible only because the callers are rare. The op is in the label now,
and the effect is visible in the measurement — `badge=0xa00d op=145` appears on
the wire where nothing did before.

**The idle detector itself was resting on a register seL4 does not clear.**
`doNBRecvFailedTransfer` sets **only** the badge register
(`kernel/src/kernel/thread.c:300`); the message-info register keeps whatever the
last `seL4_Reply` left. The loop survived on an accident — most replies carry
label 0 — but a refusal replies label 1, and after one of those an empty NBRecv
would re-dispatch op 1 (`ORCH_OP_BOOTSTRAP`) with stale message registers. The
new refusal path replies label 1, so fixing the authorisation without fixing this
would have armed it.

A sentinel written into MR0 before each receive was tried and **does not work on
this platform**: x86_64's `seL4_NBRecv` stub writes MR0..MR3 from the CPU
registers unconditionally, whatever they hold
(`libsel4/sel4_arch_include/x86_64/sel4/sel4_arch/syscalls.h:158`) — measured,
the sentinel came back clobbered. The badge is the one thing the kernel
guarantees, and it became usable only once **root itself was badged**
(`BADGE_PRINCIPAL_ROOT`), because until then 0 meant both "root is asking" and
"nothing arrived". Root mints itself the badged copy and keeps the unbadged
original for the mints into everyone else — seL4 refuses to re-badge an endpoint
cap that already carries a badge, so it cannot be done the other way round.

**The last two unapplied badges are applied now.** `BADGE_ORCH_ANOMALY_EVENT`
(0xA004) and `BADGE_ORCH_SYNTH_EVENT` (0xA006) were declared in `root/main.c`
and never used, while `proto.h` documented the anomaly event field as badged and
root copied the cap unbadged · the same false claim this section is about, one
level down. Root mints both badged now, and anomaly compares: a message on its
event endpoint without `0xA004` is refused by name. Measured: 105 anomaly events
received in a full battery, zero refusals.

**Genuinely still open, and genuinely hygiene:** `BADGE_PROCD_EVENT` (0xA008) is
a notification badge that orch tests for `!= 0`, which is what one does with an
OR'd notification word · there is nothing to compare it against. (The earlier
claim that `0xA007` was applied and never compared was stale even when written:
§5b compares it, and the positive table above compares it again.)

### 5f · FIXED · orch held the power to map into the compositor, and seL4 has no narrower form

**Re-examined. One half of the original finding was overstated and the other half
was understated; both are corrected below.**

The root of it is real and is the whole item: root mints the compositor's PML4
into orch with `seL4_AllRights`, unbadged (`root/main.c:1029`). This is the one
place root delegates the *power to map* rather than a mapping — orch can install
any frame at any vaddr in the compositor with any rights, permanently, and the
compositor holds no cap that constrains it.

**There is no capability-level narrowing available, and that is a kernel fact,
not an oversight.** `X86PageMap` takes `vspace` — the VSpace root
(`external/kernel/libsel4/arch_include/x86/interfaces/sel4arch.xml:270-281`).
seL4 x86 has no sub-vspace delegation: you cannot hand out "may map only in this
window". Holding the PML4 is all-or-nothing over that address space. So no amount
of rights-tightening on that cap changes anything, and any fix has to change
*who maps*.

The surface is small — exactly two consumers, both in `handlers_net.c`:
`orch_shm_pool_map_compositor()` and `gpu_export_to_pd()`.

#### What the framebuffer half actually is

The original text called the scanout "the one frame set that is RW on both
sides", against the producer-RW/consumer-RO discipline. **That reading is wrong.**
The compositor *composites into* the scanout and orch DMA-flushes it to the
virtio-gpu, so the compositor is the producer and orch the consumer — RW on the
compositor side is the correct direction, not a violation. And `seL4_AllRights`
on a frame cap-copy is cosmetically alarming but not a hole: only the R/W bits
affect a page mapping.

What *is* wrong there is something the original missed: **orch keeps writing the
buffer after exporting it.** `virtio_mouse.c:166` draws the cursor into it and
`console_fb.c:70` renders into it. So the scanout is a shared buffer with **two
writers and no arbitration**, one of which is the untrusted side. That is a real
defect, it is not fixed by rights, and it is independent of the PML4 question.

#### The design, and why the obvious alternative is rejected

Two shapes are possible.

**A · invert it — the compositor maps its own memory.** orch sends a *frame cap*
over the wayland endpoint it already holds (its copy is `seL4_AllRights`, so it
can Grant), and the compositor maps it into its own vspace. Authority then flows
down as a specific object instead of a key to the whole address space. The cost
is that the compositor needs its own untyped budget and an allocman to build page
tables — root delegates it none today.

**B · root interposes a mapping service.** Root already holds both PDs, and its
final `while (1) seL4_Yield()` (`root/main.c:1951`) is a busy spin that could be
a `seL4_Recv` loop enforcing an allowed vaddr window.

**B is rejected.** It turns the most privileged component in the system into a
runtime IPC service with a liveness dependency, and re-creates a monitor that
arbitrates on everyone's behalf — which is the opposite of what a capability
system is for. Cheaper to write, worse to argue about.

So: **A**, and it is a real project rather than an edit — untyped delegation to
the compositor, an allocman bootstrap inside it, a cap-receiving IPC path, and
both mapping sites rewritten as "send frame + vaddr" with the compositor doing
the `vspace_map_pages_at_vaddr`. It lands in the least gate-covered path in the
tree (the graphical one), which is exactly where a half-finished change would be
hardest to notice.


#### The instrument exists now, and it did not before

`tools/compositor-map-gate.sh`. Built first, deliberately: the smoke suite has
**zero** wayland or GPU checks and there was no dedicated gate, so the inversion
would have landed with nothing able to notice it breaking.

The assertion is on content, not presence. The compositor logs an FNV-1a of each
committed buffer; counting commits would only prove the Wayland protocol answers,
while counting **distinct hashes** proves varied bytes actually crossed the shared
mapping. A broken mapping still answers — it just returns the same hash forever.

It also boots with `-device virtio-gpu-pci`, because without it
`gpu_export_to_pd` never runs and the boot says `[gpu] no virtio-gpu · headless`,
which an unwary gate would read as success. Both halves of the mapping surface
are covered:

```
SUPERFICIES · 10
CONTENIDO   · 255 commits · 77 hashes distintos
SCANOUT     · exported to compositor 1280x800 stride=5120 @0x71000000 (1000 pages)
PASS
```

#### Step 1 · LANDED · the compositor can now build a mapping of its own

The inversion is blocked on something more basic than IPC: before any cap can
travel, the receiver has to be able to *map* it, which means retyping page
tables, which means owning untyped. The compositor had none — a `seL4_Recv` loop
with no memory of its own.

It has three 64 KiB blocks now, and the machinery is deliberately minimal: a bump
allocator over them and a retype-on-demand map that recovers from
`seL4_FailedLookup` by building PDPT → PD → PT outermost-first (seL4 reports a
missing level without saying which). No allocman, no `vspace_t`. The compositor
faces hostile clients; a general allocator in there would be a larger thing to
defend than the problem being solved.

**RETYPED, NOT DELEGATED**, and that distinction cost two boots. Handing over
whole existing untypeds puts the compositor in direct competition with root's
allocator and with orch's delegation, and the competition has no good side:
taken early, root starved and sotOs-shell never spawned (`spawn_native=0`, no
demo); taken late, every suitable block was gone. The blocks small enough that
orch does not want them are exactly the ones root's allocman has already carved
up — measured, the first four candidates all failed to copy with *"Error deriving
cap"*, which is `ensureNoChildren` saying so. `vka_alloc_untyped` asks the
allocman for a small untyped the normal way, so it competes with nothing.

The self-test writes a pattern through the new mapping and reads it back, because
a line that says *"mapped"* without touching the page would pass with a mapping
that resolves to the wrong frame:

```
[root] wayland untypeds · 3 x 16 bits · first compositor slot=9
[wl-compositor] untypeds: 3 (first=9) · free slots from 12
[wl-compositor] self-map · frame mapped @0x60000000 · readback OK
lineas=29340  abort=0  demo=1  spawn_native=8
```

`tools/compositor-map-gate.sh` re-run after: 10 superficies, 256 commits, 75
hashes distintos, scanout exportado — identical to before the change.

#### Step 2 · LANDED · the first capability transfer in sotOs, and what it cost to get right

`grep seL4_SetCapReceivePath` returned nothing before this: no component had ever
sent or received a capability over IPC. Both mapping sites are now *send frame,
receiver maps* (`include/orch/wl_ctl.h` is the contract), and **the PML4 mint is
gone** — `bs.wayland_pd_slot` is written 0 and orch reports what it reads, so a
regression that starts minting it again says so on the console:

```
[orch] wayland PD cap slot=0 (not held · compositor maps its own)
```

Four things had to be understood, and three of them only became visible because
something contradicted a comfortable reading of a log line.

**One · a 13-bit CSpace aborts root.** The static slot map wants one cslot per
shared frame, which does not fit in the default 4096. Raising the compositor's
CNode to 13 bits killed root during the *next* process spawn, in sel4utils'
`VSPACE RECURSION ON MALLOC` guard — 128 KiB more of CNode is enough to go over a
cliff root's allocator already sits on (the same one that starved sotOs-shell
when untypeds were taken from it in step 1). So the map lives inside 4096 slots,
and the cost is stated rather than hidden: a pool above 2.75 MiB is refused
*whole*, never mapped half. Measured, the largest a real client asks for is 250
pages.

**Two · a receive path aimed at an occupied slot drops the cap silently, and the
drop reported success.** The landing slot was a constant, 11 — and 11 held a
delegated untyped, because root places those right after its other caps. The
kernel cannot deliver into an occupied slot, so it delivered nothing:
`extraCaps` came back 0, the control message fell through to the Wayland
dispatcher, and `MR0 = WL_CTL_POOL_FRAME = 1` reads there as `wl_display.sync` —
**which replies label 0.** orch was told every frame was accepted while nothing
had been transferred at all. The landing slot is taken from the compositor's own
free range at run time now, and the deeper repair is that a control reply carries
the vaddr actually mapped, which the sender knows independently. A misroute
cannot look like a mapping any more.

**Three · an IPC cap transfer creates a SIBLING, not a child.** The teardown was
designed to need no protocol: orch keeps its copy, so `seL4_CNode_Revoke` on it
would delete the compositor's derived cap and unmap it, with no cooperation
required from a component holding a client's buffer. That is wrong, and the
kernel says why — `isCapRevocable` is false for a frame cap, so `isMDBParentOf`
never holds and the transferred cap is a sibling nothing orch owns can reach.

The revoke returned `seL4_NoError` every time. It was a successful no-op.

What it cost, measured: the compositor's caps stayed live, so the kernel kept
counting those frames as allocated, the untyped's watermark never rewound, and
**the second pool of the boot failed** — `Untyped Retype: Insufficient memory`,
nine commits into a run that normally does 256. The worse half of the same
mistake is that orch handed the frames back to its allocator while another
process still had them mapped: a use-after-free of physical memory.

So teardown is explicit (`WL_CTL_POOL_DROP`) and synchronous — the frames do not
go back to the allocator until the compositor says its mappings are gone. DROP
carries no capability, which is what forced the badge: *"this message carries a
cap"* cannot discriminate a message that carries none. root mints orch a second,
`BADGE_WL_ORCH_CTL` cap to the same endpoint, and the two guards cover different
failures — the badge keeps a guest's wire words from reaching the control path,
`extraCaps` tells a transfer that delivered a cap from one whose receive path was
bad. The field that carries the new slot is word 123 of the bootstrap, which only
fits because §5m fixed the truncation.

**Four · a pool that GROWS is the same object.** `orch_shm_pool_grow` mapped the
new frames through the PML4 too. Left alone it would have kept exactly the cap
this section removes alive for every client that resizes a pool — which
libwayland-cursor does on the first pointer motion.

**Measured, gate and baseline identical:**

```
SUPERFICIES · 10          CONTENIDO · 256 commits · 75 hashes distintos
SCANOUT     · exported to compositor 1280x800 stride=5120 @0x71000000 (1000 pages)
[orch-shm] pool id=0 · 250 frame cap(s) sent · compositor maps @0x60000000
[wl-compositor] ctl drop pool=0 · 250 frame(s) unmapped + deleted
[orch] wayland PD cap slot=0 (not held · compositor maps its own)
```

The compositor spends one of its three untyped blocks over a full battery, with
no map failure and no cslot exhaustion.

**What this does NOT fix**, and rights cannot: the scanout still has **two
writers and no arbitration** — the compositor composites into it while
`virtio_mouse.c` draws the cursor and `console_fb.c` renders into the same
buffer, one of those being the untrusted side. That was identified above as
independent of the PML4 question and it remains open.

### 5g · FIXED · the two ELF loaders disagreed about W^X

The dynamic path reserves every guest `PT_LOAD` `seL4_AllRights`
(`src/lucas/elf_segments.c:346-348`, acknowledged at `:294-295`), so a dynamic
PIE's text is writable at load time and W^X is delegated to the attacker's own
`ld-musl`. A guest that simply declines to `mprotect` keeps RWX text. The static
path derives rights from `p_flags` and does not have the hole.

It compounds with fork: a forked child maps RO cap-copies of the **parent's**
TEXT frames at the same vaddrs (`src/orch/fork.c:212-237`), and on the dynamic
path the parent's own mapping of those frames is writable — a live write channel
from one sotbox into the instructions another is executing.

**Fixed by deriving rights from `p_flags`** — `PF_W` → `seL4_ReadWrite`, else
`seL4_CanRead`. Safe to narrow because the child's mapping is not how the bytes
get in: the load loop copies through `sel4utils_dup_and_map`, a separate
loader-side mapping of the same frame in orch's vspace, so nothing writes through
the child's view during load.

`PF_X` is deliberately **not** handled. Execute-never on x86 is a page
VMAttribute, not a cap right, so the no-execute half of W^X is a separate change
and is not claimed here.

**Verified against a real dynamic loader, because the suite could not see it.**
None of the 53 smoke checks assert anything about the dynamic path, and the lean
boot never enters it — a first measurement showed "no regression" while the code
under change had not executed once. With the FULL demo battery:

```
dyn load complete · base=0x100000000      (the PIE)
dyn load complete · base=0x140000000      (ld-musl / ld-linux)
GNU bash, version 5.2.37(1)-release (x86_64-pc-linux-gnu)
root:x:0:0  ×6      total  ×15      VMFault: 0
```

A Debian glibc-dynamic `bash`, loaded by the real `ld-linux-x86-64.so.2`,
relocates and runs with its text mapped read-only. Had the loader needed to write
its own text, it would have faulted on the first relocation.

### 5h · FIXED · heavy-arena teardown returned before the foreign-cap sweep

`seL4_CNode_Revoke` on the arena untyped deletes only objects retyped *from* it.
Caps that are not its children — the badged fault-EP mint, parked kernel reply
caps, a fork child's RO copies of the parent's TEXT — survive. That is precisely
why the light path sweeps its whole cslot range with `seL4_CNode_Delete`
(`src/orch/arena.c:360-370`, using `cslot_bump` as a high-water mark).

The `if (a->is_heavy)` branch at `:346-358` returns at `:358`, before that sweep,
and hands its borrowed slots back with a bare `vka_cspace_free` at `:349` —
which is a free-list push with no delete
(`external/seL4_libs/libsel4allocman/src/allocman.c:109-112`). A later allocation
can be handed a slot that still holds a live cap, and a heavy fork child's RO
view of another sotbox's TEXT outlives the box it belonged to.

**Fixed by deleting each borrowed slot before returning it.** The heavy branch
now iterates `g_heavy_alloc[]` — the slots are borrowed allocman slots, not a
contiguous range, so it cannot reuse the light path's `base + cslot_bump` window
— and issues `seL4_CNode_Delete` on each before `vka_cspace_free`. Delete on an
already-revoked slot is a harmless no-op, exactly as on the light path.

Worth noting how the hole survived: `arena_cspace_free` already deletes before
reclaiming, so the arena's *own* vka is safe. The heavy branch called
`vka_cspace_free(orch_vka(), …)` — the **global** allocman vka — and so went
round that protection.

Verified on a FULL boot, where the heavy path runs twice:

```
heavy revoke · pool slot 0 · ut=93300  · swept+freed 11038 borrowed cslots
heavy revoke · pool slot 0 · ut=107315 · swept+freed 10676 borrowed cslots
abort=0 · VMFault=0 · glibcdyn still runs (GNU bash ×2, /etc/passwd ×6)
```

The cost is ~22k extra `CNode_Delete` calls per boot at teardown, all of them
no-ops on already-revoked slots. That is the price of not handing a live cap to
the next allocation.

### 5j · FIXED · `mmap.mmap()` was refused with EINVAL in the guest

Found while building a probe for §5d, not by looking for it. A compatibility
gap, and the kind the fidelity matrix is supposed to enumerate.

Measured in one boot, four commands down one SSH session, unbuffered
(`python3 -u -c`) so that *where it stops* is the diagnosis:

| command | length | result |
|---|---|---|
| `print(...)` | 26 | **ok** |
| `import mmap; print(A); mmap.mmap(-1,4096); print(B)` | 85 | prints **A**, never **B** |
| padded but trivial | 486 | **ok** |
| the §5d probe | 571 | prints nothing at all |

So: the module **is present and imports fine**, and command length is not the
problem up to 486 at least.

**Correction to the line above, and it matters.** I first wrote that the call
"does not come back". It comes back immediately, with `EINVAL`. CPython raises
`OSError`, and the traceback goes to **stderr**, which does not reach the
console — so "no success marker" looked like "no return". The evidence was
already on disk in the run that produced this table; I had not grepped for
`syserr`:

    [syserr] sysno=9 -> -22 (a0=0x0 a1=0x1000 a2=0x3)

`sysno=9` is mmap, `-22` is `EINVAL`, and the arguments are exactly
`addr=NULL, len=4096, prot=PROT_READ|PROT_WRITE`. Error return, not a hang —
which is a different class of defect and needs a different fix.

**Root cause · one predicate.** `src/lucas/handlers_mem.c` asked *"is
`MAP_PRIVATE` set?"* on the anonymous path, when Linux's rule is *"is exactly
one of `MAP_PRIVATE` / `MAP_SHARED` set?"*. So every `MAP_SHARED|MAP_ANONYMOUS`
mapping was refused — and that is the **default** for CPython's mmap module.
`strace` of the guest's own `python3.12-static`, run host-side, gives:

| call | flags | |
|---|---|---|
| `mmap.mmap(-1, n)` | `0x21` = `MAP_SHARED\|MAP_ANONYMOUS` | **was refused** |
| any `malloc`-origin mapping | `0x22` = `MAP_PRIVATE\|MAP_ANONYMOUS` | always worked |

Nothing had hit it because **the one bit that differs is the one bit nothing
else sets**. The mmap module also uses `MAP_SHARED` for file-backed
`ACCESS_READ` and `ACCESS_WRITE`; `ACCESS_COPY` is its only `MAP_PRIVATE` mode.

**Fixed** by widening the predicate to `!(flags & (LX_MAP_PRIVATE |
LX_MAP_SHARED))`, deliberately keeping the *neither-bit → EINVAL* half: a fix
that deletes the check instead of widening it accepts `flags==0`, and that
leniency is itself a deception tell.

`just mmap-anon` is **differential**. The guest's interpreter also runs on the
host (`PYTHONHOME=external/python/install`), so the gate measures Linux's answer
on every run and asserts sotOs agrees, instead of hardcoding what Linux is
supposed to say. It asserts the positive (a write round-trips through the buffer
protocol — buffer access issues zero syscalls, so the round-trip proves real
writable frames) and the negative (`mmap.mmap(-1,4096,flags=0)` still `EINVAL`;
CPython ORs in `MAP_ANONYMOUS` for `fileno == -1`, so that *is* the neither-bit
case). The negative is the half this fix could have broken.

**Still open, deliberately not bundled:**

- `msync` is absent entirely — no dispatch case, not in the safe-noop table — so
  `m.flush()` raises `ENOSYS`. For an *anonymous* mapping `msync` is a genuine
  no-op and allowlisting it is honest; for file-backed `MAP_SHARED` it would be
  a lie, and that is separately unsupported.
- The anonymous path has **no length cap** while the file path caps at 16 MiB,
  and `pages = (length + 4095) / 4096` is unchecked. Widening the flag gate
  slightly widens what reaches it.
- The 571-char probe printing *nothing* is a separate, softer question, and is
  **not established**. Its `print` precedes its `mmap.mmap`, and with `-u` that
  line should have appeared. The likeliest reading is that a 64 MiB anonymous
  mapping — eagerly backed per §5d.1, so 16384 real frames out of the box's
  arena — tears the sotbox down hard enough that bytes still in its `shell_out`
  ring are lost. Recorded so it is not confused with the finding above, which is
  measured.

### 5k · FIXED · a spawn argv that did not fit ran a *different* command, silently

The most valuable thing found today, and it was found by refusing to stop at
four plausible explanations that were all wrong.

orch held the spawn argv in a **512-byte pool** and `break`-ed on overflow —
silently dropping the entries that did not fit, then spawning the binary with
whatever survived. Four call sites shared the loop: python argv, apt argv,
heavyexec argv, and heavyexec **envp**.

For `python3 -u -c "<prog>"` that meant any program over ~497 bytes was spawned
as a bare `python3 -u -c`, and CPython answered *"Argument expected for the -c
option"* — on **stderr**, which does not reach the console. From outside, the
command simply vanished.

The arithmetic is exact: `"python3"` + `"-u"` + `"-c"` is 14 bytes of pool, so
497 is the last program that fits in 512.

| program bytes | result | spawn log |
|---|---|---|
| 440 / 470 / 490 | ran | `argc=4` |
| 500 / 520 / 560 / 640 | vanished | `argc=3` |

**This is not a size limit. It is a wrong command.** The attacker asks for one
thing and the honeypot runs another, with no error anywhere they can see —
simultaneously a compatibility break, a deception tell, and a forensic lie
(the transcript records what was typed; the box ran something else).

**Four hypotheses were refuted by measurement before this one was found**, and
every one of them was plausible with the evidence available at the time:

| hypothesis | how it died |
|---|---|
| the `mmap` module is missing | `import mmap` works; so does `mmap.mmap(-1,4096)` on the host |
| shell quoting is lost | the execve log says `argv(4)` — the program is one argument |
| a 64 MiB anonymous mapping kills the sotbox | the size ladder ran 1/8/24/32/48/64 MiB clean and finished |
| a line-length cap in the transport | `SSH_PL_MAX` is 2560, `CHANNEL_DATA` caps at 1024, and the segment **arrived and was ACKed** at `len=564` |

The cause was above all of them, in orch's own spawn path.

**The one thing that made it visible was redirecting stderr.** Being blind to
fd 2 is what made three unrelated failures — a missing module, an `EINVAL`, and
this — look identical from the console. §5j's first write-up ("the call does
not come back") was the same blindness.

**Fix:** one helper, `orch_pack_strv`, at all four sites.

- Pools sized for real commands: python **64 KiB** (an attacker pasting a
  base64 payload is ordinary, and Linux allows 128 KiB for a single argument),
  apt and heavyexec 16 KiB. Against orch's 48 MB of `.bss` (§3) this is noise.
- Overflow **refuses, loudly**, and empties the output vector so no caller can
  spawn a truncated command. Silently running a different command is the worst
  of the three options; refusing loudly is an acceptable fallback.
- `g_python_argv_refused` separates *"`argc==0` because bare `python`"* (run the
  REPL) from *"`argc==0` because we refused"* (run nothing). Conflating them
  would turn a rejected one-liner into an interactive REPL — the same
  runs-a-different-command failure in a new costume.

**Not separately measured:** apt and heavyexec. Identical by construction. A
truncated `apt install` list installs a different set than the one asked for,
and the **envp** case is the quietest and the nastiest — losing `TERM` does not
fail, it makes the TUI render wrong, which reads as the program being broken.

`just argv-length` walks a ladder to 4 KiB with a marker at **both** ends and
stderr redirected. Both markers matter: a start-only marker cannot tell
"arrived truncated and ran" from "never ran", which is the distinction the bug
turns on — the first version of the probe had exactly that flaw and could not
have diagnosed itself. The gate opens with a deliberate `ZeroDivisionError` so
a run where stderr is not visible reports INCONCLUSIVE rather than lying.

### 5l · FIXED · every SSH session's keystrokes landed in shell ring slot 0

The most serious defect found today, and it turned up as a margin note while
chasing something else.

net-synth allocates a shell ring slot per connection (`synth_shell_slot_alloc` /
`synth_shell_slot_of`) and `main.c` initialises all four with
`BYTEPIPE_SHELL_IN_VADDR_N(si)`. But the `CHANNEL_DATA` handler pushed to the
**unindexed** `BYTEPIPE_SHELL_IN_VADDR`, which `include/sotnet/bytepipe.h:64`
defines as `_N(0)`. Every session's keystrokes therefore went into slot 0's
ring regardless of who typed them, while orch reads slot N per sotbox
(`st->ssh_ring_slot`).

Found by reading. **Measured before being claimed** — two sessions opened at
once, each writing a marker named after itself and then looking for it:

| | |
|---|---|
| `client-A.log` | empty |
| `client-B.log` | **both** sessions' commands, prompt echo included |
| cross-traffic | 4 lines of A's traffic on B's channel, 0 the other way |

```
db-prod-07:/# echo ROUTE-A-alive
ROUTE-A-alive
db-prod-07:/# echo ROUTE-B-alive
ROUTE-B-alive
```

One attacker's commands executed in another attacker's shell, and the forensic
transcript attributed them to the wrong session. For a honeypot that is worse
than a correctness bug: an attacker watching their own typing appear in someone
else's terminal — or vanish — is about as loud a tell as it gets. It also means
**the capture rings record the wrong attribution**, so any evidence taken from a
period with concurrent sessions is suspect.

**Nothing in the tree could have caught it.** The concurrency gate measures that
sessions are *served* — shell spawned, banner delivered — not that typed input
reaches the shell that typed it. **1461 endurance sessions passed over this.**
It is the clearest example yet of a gate that measures the thing next to the
thing that matters.

**Fix:** `synth_shell_slot_of` is no longer `static`, and `CHANNEL_DATA` routes
to `_N(si)`. A conn with no slot now drops its bytes **with a log** rather than
defaulting to slot 0 — defaulting to slot 0 is the bug.

`just ssh-input-routing` opens two sessions at once and checks **cross-session
leakage first**, because a session receiving another's output can still look
alive by every other measure.

> The gate needed correcting before it could be trusted, and in the same way
> five other instruments did today: it read the serial console, where busybox's
> stdout never goes — only CPython writes there, being its own box attached to
> it. It reported *"0/2 sessions reached a live shell"* in the same breath as
> *"shells spawned: 2"*, a contradiction entirely its own. See
> `sotos-serial-log-extraction` in the memory notes.

### 5m · FIXED · the BOOTSTRAP message was three words too long, and nothing failed

`orch_bootstrap_info_t` is the one message that establishes orch's entire view of
what root delegated: every EP slot, every IOPort cap, the untyped table, the IRQ
caps. It had grown to **123 words**. `seL4_MsgMaxLength` is **120**.

Nothing failed. `seL4_SetMR` past the limit writes into the IPC buffer's own tail
(`userData`, then `caps_or_badges`) and the kernel simply delivers the first 120
words. The receiver reads zero in the last three fields — and zero is exactly
what "root did not delegate this" looks like, which is how orch read it.

Measured, both ends of the same boot:

```
[root] ... ntf_orch=52  irqh_orch=53  pith_orch=54     ← root really filled these
[orch] BOOTWIRE recv_len=120 struct_words=123 msgmax=120
[orch] BOOTWIRE tail lwip_ntf=0 lwip_h=0 pit_h=0       ← orch saw none of them
```

**Two consequences, both real, neither of which announced itself.**

*One.* The lost fields are the second NIC's IRQ Notification + IRQHandler and the
PIT tick handler. So the IRQ-driven egress path fell back to busy-poll on every
boot, and the PIT tick that `proto.h` describes as *"breaks the TX-completion
deadlock that stalls a pure blocking-Wait at one TX-ring fill"* had never once
run. The comment was documenting dead code.

*Two, and worse.* orch derives `free_start` — where its allocman may begin
handing out cslots — as the maximum over every slot root reports filling. Three
of those reports were the lost ones, so `free_start` stopped at **52** while root
had filled **52, 53 and 54**. orch's first arena retype then targeted an occupied
slot, the kernel answered `Slot #52 in destination window non-empty`, and that
surfaces as `seL4_DeleteFirst` — the same code an untyped with children returns.
§5a read it as the latter and permanently excluded a healthy 32 MiB block.

One truncated message, three symptoms, and the only honest witness for months was
a single kernel line naming a cslot.

**The fix, and why it is shaped this way.** The overflow goes in its own message,
sent *before* the head, and orch's existing handler overlays it in place
(`ORCH_OP_BOOTSTRAP_TAIL`). Tail first is deliberate: the receiver never holds a
half-initialised bootstrap, and a lost tail degrades to the zeros it already
produced rather than to a new failure mode.

But the message split is not the repair. **The repair is the guard**, in
`include/orch/bootstrap_wire.h`:

```c
_Static_assert(ORCH_BS_TAIL_WORDS + 1 <= (size_t)seL4_MsgMaxLength,
               "orch_bootstrap_info_t overflows TWO messages · add a third chunk");
```

The next field appended past the limit is now a build error instead of three
silent zeros. It lives in its own header because `proto.h` is included by
translation units that never see `<sel4/sel4.h>`.

**Measured after**, same boot shape:

| | antes | después |
|---|---|---|
| BOOTSTRAP | 123 enviadas, 120 entregadas | `head=120 + tail=3 = 123` |
| `free_start` | 52, con 52/53/54 ocupados | 55 |
| canal IRQ lwIP | `ntf=0` → busy-poll | `ntf=52` → IRQ-driven egress armed |
| `destination window non-empty` | 1 | 0 |
| pool de arenas | 7 (ut=23 excluido) | 8 |

Boot healthy throughout: 29064 líneas, `abort=0`, `demo=1`, `spawn_native=8`.

**The gate, and the mutant that proves it.** `tools/bootstrap-wire-gate.sh`
(`just gate-bootstrap-wire`). Its load-bearing assertion is FRONTERA: every slot
root announces filling in orch's CSpace must be **below** orch's `free_start` —
two numbers produced by two different processes, which is the only way this class
of corruption is visible at all, and which neither end can check alone.

A gate that has never been seen to fail asserts nothing, so the truncation is
reinstatable: `cmake -DSotOsBootstrapNoTail=ON`. Against that build all four
assertions fail, and the arena probe correctly reports `ARENA CSLOT WINDOW DIRTY
· ut=23 is HEALTHY but slot(s) 52..54 already hold a cap` — which is also the
proof that §5a's corrected diagnosis works.

### 5n · FIXED · 48 places killed a session and none of them said why

`ssh_transport.c` set `c->aborted` at **48** sites and not one printed. After
that, `consume()` returns 0 for every frame, so the connection goes permanently
mute — the session simply stops. An operator could not tell a client disconnect
from a crypto mismatch from a malformed packet from a bug in sotOs.

That is a hole in the record. A honeypot's product is the account of what an
attacker did, and *"the session ended, cause unknown"* is a missing page. Three
separate investigations were lost to this class of blindness in one day.

**Fixed** by `ssh_abort(c, "reason")`, which prints once per connection with
`conn_id`, `phase`, `recv_enc`/`send_enc` and `rxlen`. Two deliberate choices:

- the **line number rides on `__LINE__`**, not in the messages. 48
  hand-maintained location strings would drift from the code the first time
  anyone edits this file, and a forensic log pointing at the wrong line is worse
  than one pointing nowhere. The string says *what*, the line says *where*, and
  they cannot disagree;
- **once per connection**, first reason wins — the first is the true one and the
  rest are consequences, and serial output here is a real VM-exit that this
  project already treats as a timing tell.

**Verified end to end.** `just ssh-abort-log` sends a plausible ID line followed
by a `packet_length` of `0xFFFFFFFF`:

```
quiet   · no abort line during the healthy session
speaks  · [ssh] conn=2 ABORT · cleartext pktlen <2 or >SSH_RX_MAX-4
          · ssh_transport.c:767 (phase=1 recv_enc=0 send_enc=0 rxlen=68)
PASS
```

The reason names the condition the probe actually violated, and
`phase=1 recv_enc=0` places it pre-KEX in cleartext, which is where a bad length
belongs. Both halves are asserted, and the healthy session runs **first** so
"quiet" is a claim about a session that demonstrably worked: 48 new prints on
the hot path are a fine way to make every good session noisy.

**The reason strings were adversarially verified**, and that is what made them
worth having — six classes of over-claim were caught before shipping:

| what was wrong | why it mattered |
|---|---|
| `!ok \|\| z == 0` described as an all-zero-K guard only | "low-order point" sends the reader hunting an attacker when a `mul` failure fits equally |
| the AEAD sites collapse **five** distinct rejects into one `-1` | leading with "tag mismatch" reads as tampering when it may be framing |
| "RSA-amp" / "rekey flood" | motive lifted from a code comment; the condition is just `phase >= SSH_PHASE_KEXED` |
| one site named `V_S` (19 B hash input) | the buffer checked holds `SSH_ID` (21 B wire line) |
| MaxAuthTries described as an error | it is a **deliberate** teardown, and the message must not claim the DISCONNECT reached the wire — `ssh_emit` can return 0 without setting abort |

Count settled at 48: `grep` returns 49 because line 74 is the assignment inside
`ssh_abort_at` itself. Applied by a script that refuses to run unless the
table's lines and the file's sites match exactly.

**Still open, deliberately:** separating the AEAD failures for real means
widening `gcm_open`/`cc20_open`'s return codes rather than guessing in a string;
and several of these aborts sit where a real sshd would send
`SSH_MSG_DISCONNECT` with a reason code before closing — dropping the TCP
connection silently instead is itself a fingerprint.

### 5i · cosmetic · duplicated block in the fault loop

`src/orch/fault_loop.c:287-301` contains the same WINE-M1 comment and
`sotbox_vfork_resume_parent(st)` call twice, back to back. Harmless — the
function is idempotent by construction (`fork.c:1147`) — and the same shape as
the scripted-edit self-rematch that duplicated lines in `handlers_fs.c` and
`iomux.c`. Delete one copy.

### What to turn into a gate

Six of these are pure syntax over literal call sites, so `just tidy` can hold
them once fixed:

1. every cross-domain `vka_cnode_copy` uses `seL4_CanRead` and its
   `sel4utils_map_page` matches (falsified today only by `virtio_gpu.c:319`);
2. the delegation file set is exactly `{root/main.c, root/bootstrap.c,
   orch/spawn_native.c}` and the foreign-CNode-write set exactly
   `{client_setup.c:92, fork.c:1017}`;
3. every `BADGE_*` macro is both applied by a mint and compared by its receiver;
4. each badge value has exactly one destination process, and each
   (process, endpoint) pair appears exactly once;
5. all three `SetFlags(linuxABI)` sites terminate setup on error;
6. no early return between the arena `Revoke` and the cslot sweep.

## 6 · FIXED · four tells a guest could measure without privilege

Grouped because they share a shape: in each one the system gave two different
answers to the same question, and the contradiction was reachable from inside
the box with no exploit, no timing, and usually two commands.

### 6a · `fork()` returned a slot index, not a pid

`sotbox_fork` returned `child->synthetic_pid`, which is `slot + 1`, so a shell's
`$!` was a single digit. That range collides head-on with the synthetic `/proc`
persona the same tree serves (`backends_proc.c`: 1 init, 2 kthreadd, 3 rcu_gp,
9 ksoftirqd/0, ...):

    $ sleep 300 & echo $!
    3
    $ cat /proc/3/comm
    rcu_gp

The guest asks about its own child and is told it is a kernel thread.

There were four spaces in play, not three. `getpid()` answered
`sotos_pid_display(slot+1)`; `ps` and `/proc` rendered
`sotos_pid_display(procd's own monotonic counter)` — the same map applied to a
*different* input; and `set_tid_address` returned the raw index, which musl
caches as `td->tid`, so a threaded process reported `tid=3` to itself while
`gettid()` said 43465.

`synthetic_pid` keeps its meaning: it is an index that addresses the slot table,
the anomaly ring, the zombie table and the fault-EP badge, and it never crosses
to the guest. What crosses, crosses translated — five sites out (fork, vfork,
both wait4 paths, set_tid_address) and two in (kill, wait4). The translation
needs no table and does not care that the process has already died, which wait4
requires: every assignment site in the tree computes
`sotos_pid_display(synthetic_pid)`, and that generator is stateless by design,
so the map *is* the function and the inverse is a scan of eight.

`/proc` resolves through the sotbox that owns the procd slot rather than through
procd's counter, and `ppid` is translated too — renumbering children without
renumbering the ppid that points at them leaves `ps` showing processes whose
parent does not exist, which is a different incoherence, not a smaller one.

**Not closed by this:** `display_pid = f(slot+1)` and slots are recycled
immediately, so two consecutive children in the same slot get the SAME visible
pid. Linux does not reuse pids that fast. The tell moved from the range
(obvious) to the sequence (subtle).

Gate: `tools/pid-unify-gate.sh`. Before: `$!=1`, and reading `/proc/1/comm`
killed the session. After: `$!=43465`, `comm=sleep`, `kill -0` succeeds.

### 6b · `PROT_NONE` meant two different things

`mmap(PROT_NONE)` installed the page with `seL4_CanRead` — readable — while
`mprotect(prot=0)` used `seL4_NoRights`. The justification in the tree was "seL4
forces at least CanRead", and it is false:
`maskVMRights(VMReadWrite, NoRights)` tries its three guards and falls through
to `VMKernelOnly` (`external/kernel/src/arch/x86/kernel/vspace.c:673-690`), and
`SuperUserFromVMRights(VMKernelOnly)` is 0 — the PTE ends up present and
writable but supervisor-only, so any guest access takes a #PF. That is
PROT_NONE in hardware, with no guard-page handler needed.

`mmap` also contradicted *itself*: a large PROT_NONE region takes the
reservation early-return and is never backed, so it already faulted. Only the
small case was readable. One literal closed both.

Raising rights later needs no remap — `decodeX86FrameInvocation` masks from the
frame cap's own `capFVMRights` and never narrows it — so musl's guard-page idiom
(`mmap PROT_NONE` then `mprotect RW`) is unaffected. `just gate-mapfixed`, which
reserves 1.25 GiB PROT_NONE and mprotect-commits inside it, passes.

Gate: `tools/protnone-gate.sh` + `src/test/sotOs-protnone/`. The fixture forks
because it must: sotOs does not deliver SIGSEGV to a guest handler, so a process
that touches the page cannot report afterwards. It is freestanding
(`-nostdlib`, raw syscalls) so the host `cc` builds it — its sibling
`mapfixed.bin` needs a musl-cross toolchain this environment does not have, and
a fixture that cannot be rebuilt stops tracking the code it measures.

### 6b-bis · FIXED · `fork` was a protection laundry

Found by accident, and worth more than the item that found it.

Because the PROT_NONE fixture has to fork, its first two probes were reading a
page that `fork` had COPIED — and `src/orch/fork.c` reserved every region of the
child with `seL4_ReadWrite` unconditionally (`copy_region`, `copy_page_res`),
never consulting the parent's per-page rights. A `PROT_NONE` page came back
readable in the child, and by the same mechanism a read-only page came back
WRITABLE: any `mprotect` hardening was bypassable by forking, in two lines from
the guest.

The first version of the fixture could not say which of two very different
faults it had found — "the child survived" is equally consistent with *mmap
never protected the page* and with *it did, and fork handed over a writable
copy*. A third probe that maps its own page INSIDE the child settles it, and the
numbers separate cleanly:

    antes    A(fork+mmap)=0      B(fork+mprotect)=0      C(propia)=35584
    después  A=35584             B=35584                 C=35584
    Linux    A=11                B=11                    C=11

(35584 = 139<<8 · the wait status of a fault-killed child.) A verdict without a
subject is not a verdict.

**The fix is an exception table, not a VMA tree.** Almost every page is
ReadWrite, so only the departures are recorded and a lookup that misses means
"the default" — which keeps it small enough (64 entries) to ride along on the
`*child = *parent` copy that already existed. Four places where it could quietly
lie, and what each does about it:

- `mmap` records AFTER mapping: a span that never mapped has no protection to
  inherit, and recording it would make fork narrow pages the guest does not have.
- `mprotect` records BEFORE its remap loop, because that loop is best-effort on
  partial failure (Linux semantics); recording afterwards would drop the
  protection for the pages that *did* change.
- `munmap` records ReadWrite, which punches the range out without storing
  anything. Otherwise the record outlives the mapping and a later `mmap` at the
  same address gets narrowed *in a forked child* to whatever the previous tenant
  asked for — a protection the guest never requested, appearing only after a
  fork.
- recording punches out every existing overlap first, splitting entries where
  needed. Without it an `mprotect(RW)` over a previously `PROT_NONE` span leaves
  the old entry standing and fork re-applies a protection the guest had lifted.

A full VMA tree remains the long answer — it would also let `/proc/self/maps`
render permissions from truth rather than from a guess. This is the part the
fork defect needs.

### 6b-ter · FIXED · a child that segfaulted hung its parent in `wait()` forever

Same fixture, same accident. It reported only two of its three probes, because
the parent never woke from the `wait4` on the one that died: three `wait4 PARKED`
lines in the serial log, two `WAKEUP`s.

One flag carrying two meanings. `st->exited` is read at the reap site as "the
guest called `exit_group`, and that path already woke the waiter", but
`src/lucas/fault_loop.c` sets it for the other sense — on reaching the
non-syscall fault cap it suspends the client and sets `st->exited = 1` with
`exit_code = 139`. `exit_group` never ran, nobody woke the parent, and the
`if (!st->exited)` guard at the reap site then skipped the one call that would
have.

Any guest program that reaps a crashing child deadlocks the same way, which in a
honeypot is a session that dies with no explanation. The call is now
unconditional, and that is safe by construction rather than by luck:
`sotbox_try_wakeup_waiter_p` only matches a box in `WAITING_FOR_CHILD` and sets
it to `RUNNING` when it wakes one, so a second call finds no candidate. The
guard was never needed to prevent a double wake — only to skip work.

### 6c · the HTTP `Date` was a constant, and `Last-Modified` disagreed with its own ETag

Two requests a minute apart carried the same `Date`. Worse, the fixed date (01
Jun 2026) was fourteen days BEFORE the box's own epoch (15 Jun 2026), so an
attacker with a shell could hold `date` next to the header and read two clocks
off one machine.

The original reasoning was sound as far as it went — net-synth has no RTC, and
an *uncalibrated* rdtsc trades a certain tell for one that drifts visibly. What
was missing was never the counter, it was the rate. orch has the seL4 kernel's
PIT calibration, so it pushes (wall seconds, TSC at that instant, Hz) with the
same fire-and-forget NBSend it already uses for entropy, and net-synth
interpolates. Outside the entropy branch: that one fails closed, but a clock has
no business depending on the TPM.

`seL4_NBSend` DISCARDS the message when the receiver is not in Recv, and the
first version lost it exactly that way — the serial log tells the whole story in
three lines: `entropy pushed`, `time pushed`, then `CSPRNG seeded`. orch
reported a send nobody received. It now retries, spaced, from both idle loops,
and orch's log says "attempt" rather than "pushed": NBSend cannot observe
delivery, so it does not claim it. net-synth logs the arrival, and that line —
on the other side — is the evidence.

Separately: `Last-Modified: Tue, 11 Feb 2026 15:03:12 GMT` beside
`ETag: "698c9a30-267"`. The tree's own comment says the ETag's hex is the
Last-Modified epoch, and 0x698c9a30 = 1770822192 is a **Wednesday**. A
fingerprinter that recomputes the weekday from the ETag catches it in one
request. Only the weekday name was wrong.

**OPEN · the clock runs ~1.6% fast**, and how that number was arrived at is the
part worth keeping.

The first reading was 79 s of `Date` movement across a *nominal* 70 s sleep —
about 13%, which would be minutes per hour against the attacker's own watch.
That was wrong: the comparison was against the nominal gap rather than the
host's actual elapsed time. Measuring the host around the two fetches gave 75 s
guest / 73 s host, and the obvious next conclusion — "2 s, that's nothing" — was
wrong too. `Date` carries whole seconds, so two readings quantise to ±2 s by
themselves; on a 73 s window the measurement simply could not resolve the
question either way.

The gate's first tolerance band was a picked ±2%, finer than the instrument
could resolve, so it failed on rounding. Replacing it with a DERIVED band — 2 s
of quantisation plus 0.5% of the window — and then lengthening the window is
what settled it:

    ventana  73 s : invitado 75 s  · +2 s · dentro de ±2.4 s → no resuelve
    ventana 310 s : invitado 315 s · +5 s · cota 3 s        → RESUELVE

Both readings are consistent with the same ~1.6% fast clock (73 × 0.016 ≈ 1 s,
310 × 0.016 ≈ 5 s). That is ~58 seconds per hour: far from the 13% first
feared, and far from harmless — a long-lived session is a long-lived
measurement, which is exactly the tell the fixed string was chosen to avoid.

Cause not yet identified. The host's nominal TSC is 2995.202 MHz and the
kernel's PIT calibration reports 2995000000, so a 1.6% error does not come from
those two disagreeing. Whether it is a WSL2/KVM TSC-scaling artefact or a real
error in `lucas_now_realtime` — which drives the guest's own `date` as well —
needs a measurement on the target hardware.

The method is the transferable part: demand more by measuring better, not by
writing a smaller number. `GAP=600` tightens the band to ~0.83% on its own.

Gate: `tools/http-date-gate.sh` — asserts the Date advances, that each weekday
matches its own date (`date(1)` parses ignoring the weekday, so it must be
compared separately), that the ETag's mtime is the Last-Modified epoch, that the
Date is not behind the box epoch, and that the drift against the host stays
within ±2%.

### 6d · the forensic transcript evicted the session first

`sottrace`'s capture table has 8 slots for ALL inbound connections, and two
defects made the SSH session the one guaranteed to lose them.

`find_or_bind` ran BEFORE the `len == 0` guard, so a zero-length append claimed
a slot, memset 128 KiB and evicted a live transcript without recording a byte.
The product reaches it: orch appends `sent`, which is 0 whenever the first
`tcp_send_data` on a live-but-unsendable conn returns <= 0.

And the eviction called itself an LRU while selecting by BIND ORDER: `bound` was
written once and never refreshed. The consequence is exactly backwards — the SSH
session stays bound longest *because it lasts*, so it was always first out.
Eight scans or TLS handshakes after it, and the one transcript worth keeping was
gone while eight records of somebody knocking on 443 survived.

Gate: `just sottrace-capture-unit` (host, no QEMU, seconds). The test existed
and was wired to NOTHING — no recipe, no CMake target, no gate referenced it —
so it had never run against either defect. Both are demonstrated separately:
against the old file it fails on the zero-length bind; against a tree with only
the recency refresh removed it fails on the transcript's length, which is the
real harm (the session keeps its slot and loses what it had typed).

## 7 · FIXED · the network surface

### 7a · nothing ever freed an SSH slot

The one that mattered, and the one every earlier fix was working around.

orch owns the TCP table and never told net-synth a connection had closed, so a
finished session kept its slot for the life of the boot. With eight slots that
is a LIFETIME limit, not a concurrency limit: every arrival past the eighth was
served by evicting somebody, and a 2400-session run logged 2359 evictions.

Everything §3b went through — the close-on-eviction, the sticky refusal, the two
phase guards that turned out to be denials of service — was an attempt to share
a resource more fairly. The resource was leaking. Measured, 24 real sessions
against a pool of 8:

    antes                       ~20 desalojos · 0 ranuras liberadas
    después, sin presión          1 desalojo  · 20 liberadas
    después, 5 handshakes lentos  7 desalojos · 19 liberadas · 24/24 servidas

Seven under artificial pressure is correct, not residual: five genuinely-alive
stuck handshakes holding five of eight slots is real pressure, and evicting
there is what a real sshd does.

**The hook is `tcp_conn_free`** — the single choke point all sixteen
connection-death sites funnel through (our FIN completing, an inbound RST, the
idle reaper, the retransmit cap, a stuck close, TIME_WAIT expiry, guest
teardown). There and not at each site: the one that got forgotten would leak a
slot forever and look like nothing.

**In band on `in_c2p`, and out of band would be WRONG, not merely fragile.** A
new connection's len=0 greet travels on that ring, so FIFO order guarantees the
old conn_id's close is processed before the recycled id's greet. `seL4_NBSend`
has no ordering relation with the ring at all — a late close could free the slot
of a LIVE session that had just been handed the recycled id, which is the
mid-handshake corruption the whole ladder exists to prevent. (It also drops the
message when the receiver is not in Recv, which already bit the time push, and a
close cannot be retried: the connection is gone.)

All five conn_id-keyed tables are freed, not just the SSH one — the four TLS
tables leaked identically and their own LRUs were evicting live sessions to make
room.

Two limits stated rather than papered over: `tcp_conn_alloc` evicts the oldest
SYN_RCVD slot with a direct memset and never reaches the hook (harmless today —
that connection has not been greeted, so it owns no responder state), and if
`in_c2p` has no room the notification is LOST and that slot goes back to
ladder-only release. Counted and printed, so a pool that starts evicting again
has a number instead of a mystery.

### 7b · FIXED · 48 aborts that never said why, and one that could not

The abort sites stopped replying and told the peer nothing. A real sshd sends
SSH_MSG_DISCONNECT with a reason code.

`ssh_abort_at` cannot emit — it has no output buffer, and several of its callers
sit in functions that never had one — but all 48 hang off `ssh_respond`'s call
tree, so the intent is parked on the connection and flushed at a single point
downstream. It must flush in the SAME call that set `aborted`, because
`ssh_respond` returns 0 for an aborted connection: anything parked and not
flushed there never leaves.

**The two-argument macro is unchanged and all 48 sites still use it.** Reason 0
means stay silent, which is both what the code did before and what OpenSSH does
at 39 of them; only the exceptions switch to `ssh_abort_disc`. That preserves
§5n's argument against a 48-entry hand-maintained table — it drifts from the code
the first time anyone edits the file — by making the default free and only the
exceptions carry written data.

**The wire description is never the forensic string.** Those say things like
`"mpint(K) > k_enc (80B)"`; handing the attacker our buffer names and constants
is a worse tell than silence.

**And the defect that made the rest dangerous.** The KEXINIT advertises the full
OpenSSH 9.7 cipher list for HASSH byte-match, including `aes192-ctr` and
`aes256-ctr`, which are not wired. The negotiation loop broke on the first
implemented cipher and, finding none, fell through to the defaults — meaning
`aes128-ctr`, a cipher the client never offered. That client was keyed wrong and
aborted hundreds of lines later.

That is exactly the case where a DISCONNECT *cannot* be sent: with the keys
wrong, an encrypted message is bytes the peer cannot authenticate. Catching it in
`negotiate()` is what makes it sayable — still pre-NEWKEYS, so it goes out in
cleartext, which is what a real sshd does for a negotiation failure. Reason 3
(KEY_EXCHANGE_FAILED); the description is the conservative short form and was NOT
byte-verified against a live sshd.

Gate: `tools/ssh-disconnect-gate.sh` — `ssh -c aes192-ctr` must fail FAST (a hang
is the defect), must name the cipher negotiation ("Connection closed" is the old
silence, "Bad packet length" is the wrong keying), must be corroborated by the
server log, and a normal session must still reach a shell.

### 7c · the port-stagger hypothesis was false; two real windows were not

The roadmap supposed :22/:80/:443 open staggered, so a scan during boot sees a
half-built machine. **They do not.** The three `tcp_passive_open` calls are
consecutive statements in one basic block with no `sotnet_poll` between them, so
the RX ring is never drained mid-sequence and no SYN can be examined between one
open and the next: from the network the three ports appear in the same observable
instant. Ten boot logs agree — three consecutive LISTEN lines, zero interleaved.
**Staggering them would have created the tell the hypothesis thought it found.**

What is real is two cold-boot windows, both affecting all three ports equally:

**(A) IP alive, all ports closed.** `sotnet_init` brings the address up inside
the DHCP path, so the host answers ARP and ICMP echo while the listeners do not
yet exist. A SYN there correctly gets a RST — but a real Linux has no such
window: sshd and nginx are bound before the interface gets its address. "Answers
ping, RSTs all three, then opens all three in the same millisecond" is not a
shape systemd or openrc produces. The binds moved ahead of DHCP; the readiness
printf did NOT move with them, because every gate waits on that exact string and
advancing it would have them dial an addressless interface — a change to the test
harness disguised as a change to the product.

**(B) SYN eaten, not RST'd** — the genuine defect. `sotnet_resolve_gateway` runs
its own RX loop with a 200000-iteration budget and discarded every non-ARP frame,
*after* `sotnet_init`. A SYN arriving there got neither SYN-ACK nor RST: to a
scanner that is "filtered", not "closed", which is the exact fingerprint
degradation `tcp.c` goes out of its way to avoid ("a real Linux keeps answering
under a scan"). The frame dispatcher was factored out of `sotnet_poll` so the ARP
loop can hand frames to it rather than growing its own half of the dispatcher.

**NOT MEASURED.** Under SLIRP the gateway answers ARP instantly — zero of ten
logs printed "ARP unresolved" — so the window is one or two iterations and does
not manifest. Over a tap device with a slow or silent gateway it opens wide.
Fixed and stated, not demonstrated; a gate for it needs a link where the gateway
can be made to stall.

## 8 · FIXED · the data plane

Four fixes, and two of the three premises the roadmap started from turned out to
be wrong. That is worth stating up front, because in both cases fixing what was
asked would have bought less than fixing what the measurement showed.

### 8a · the SHELL_OUT pump could overflow in_p2c on its own

Arithmetic, not a race. Each 1024-byte plaintext chunk leaves as an encrypted
CHANNEL_DATA: payload 1+4+4+1024 = 1033, sealed to 4+1040+16 = 1060, plus the
frame header. At 65472/1068 = 61.3, in_p2c held at most 61 chunks = 62464 bytes
of plaintext — while shell_out holds 65472. **Draining a full shell_out
overflowed in_p2c even when in_p2c started empty**: the cipher's expansion factor
is greater than one and the two rings are the same size.

The symptom is worse than the hole it was hunted for. A lapped in_p2c loses
whole FRAMES, and each frame is a complete SSH binary packet, so `seq_out`
desynchronises and the client fails the MAC on the next one. Measured:

    ANTES    HOLE_SIZE=64000 · ssh_dispatch_run_fatal: message authentication
             code incorrect            (the session dies)
    DESPUÉS  1600 of 1600 lines, consecutive

A server that corrupts its own encrypted stream is a bigger tell than one that
swallows part of an `ls`.

Checking room BEFORE the pull is what makes the fix free: `g_shell_out_rd[si]` is
net-synth's own memory, so leaving the bytes in shell_out costs nothing — the
cursor does not advance and the next poll pass takes them. What was NOT done, on
purpose: refusing at the push. All ten push sites discard the return value, so a
bare refusal would only move a silent hole to a silent truncation.

**Getting the gate to reproduce it took a second attempt, and the first one is
the lesson.** 4000 `echo` lines passed in BOTH directions — each echo is a small
write() and orch wakes net-synth between them, so shell_out never accumulates.
The window is ~3 KiB wide: below 61440 nothing overflows, above 65472 shell_out
laps directly (a different defect, deferred). The probe now builds its output
into a FILE — those writes go to sotfs, not the ring — and emits it with a single
64000-byte `dd`.

### 8b · garbage could look like a frame

The roadmap asked for magic + version + CRC16 of the payload. Mis-apportioned:
the expensive part buys least, and the one-line part that buys most was missing.

**The one line.** The lap handler resynchronised to `w - BYTEPIPE_DATA_BYTES`, an
arbitrary byte offset that almost never lands on a frame boundary — so the next
header read was whatever bytes sat there, and a plausible length delivered a
fabricated frame carrying whatever conn_id those bytes held. But `w` IS a frame
boundary on these rings, demonstrably: in_c2p and in_p2c are the only framed
rings, both producers write exclusively through `bytepipe_push_frame`, and that
does ONE push whose release-store publishes `w` only after the bytes are down.
Verified: no raw `bytepipe_push` against either ring exists in src/.

It costs nothing, either. The garbage header already failed the length check
99.9985% of the time, so the effective behaviour ALREADY was "jump to w" — with a
1.5e-5 chance of fabricating a frame first. The line makes deterministic what was
already the common case.

**The magic** is not for the lap (the line closes that) but to make the
"incomplete payload" branch decidable: without it, `avail < HDR + len` cannot
distinguish a legitimately partial frame from a garbage length, so a
plausible-but-large len PARKS the ring until enough bytes arrive to fabricate a
frame from them.

**The CRC covers the HEADER only.** The header is what gets misread; the payload
is not. That is ~150 constant cycles per frame instead of a pass over every byte
on the path each keystroke already takes, to protect bytes no misparse reaches.

Measured on the host test: 4096 of 4096 planted garbage headers were delivered
as frames against the old tree, none against this one. (The 100% is because the
test plants a plausible length on purpose; for truly random bytes the rate is
~1 in 65500 per lap.)

### 8c · the `%` was never a division

Premise false, and the measurement found something better. `BYTEPIPE_DATA_BYTES`
is a compile-time constant, so gcc -O2 lowers the modulo to a reciprocal-multiply
— five uops, no `div` anywhere. And making the size a power of two does NOT turn
the loop into a memcpy; at -O2 and -O3 it stays scalar.

    chunk   65472 loop   65536 loop   65472 two-memcpy
        1        11.2         11.4         26.2   <- memcpy LOSES here
     1024         3.5          1.9          0.114
     4096         3.7          1.7          0.100

The power of two is worth ~1.9x; the two-memcpy rewrite is worth ~28x and needs
no layout change at all. The cost was the SHAPE of the loop. The small-n fast
path is not a micro-optimisation: at n=1 memcpy is twice as slow, and n=1 is
real — the guest console writes a byte at a time.

### 8d · the ring size was a CORRECTNESS bug, not a performance one

`offset(p) = (p mod 2^32) mod D`. The ring needs two positions IN FLIGHT (less
than D apart) to never share an offset. With D = 65472 that broke exactly at the
wrap:

    offset(2^32 - 4096) = (2^32 - 4096) mod 65472 = 0
    offset(2^32)        = 0            mod 65472 = 0

4096 bytes apart instead of 65472 — so a byte written and not yet read was
overwritten 4096 bytes later. Four GiB through one ring is a long session, not an
impossible one, and nothing would have reported it. Measured with 60000 bytes in
flight across the boundary: **4080 corrupted bytes at D=65472, zero at D=65536**,
matching the predicted shift.

The layout is now exact rather than leftover — a 4 KiB header page plus 64 KiB of
data is 17 pages with nothing wasted and `data[]` page-aligned. The odd 65472
came from stealing 64 header bytes out of a 16-page region. Two `_Static_assert`s
now guard it: that the struct FITS the mapped region (raising the size without
raising the page count would put the tail of `data[]` outside the mapped frames —
a guest-side page fault, silent at compile time), and that the size is a power of
two, with the reason in the message.

**My probe failed to reproduce this at first too**: it pushed and pulled in
lockstep, so nothing was ever in flight across the boundary, and it reported zero
corruption against the OLD size. A green that meant nothing. The defect needs
data held across the wrap, which is the whole point of the property.

## 9 · FIXED · sotfs persistence

Four fixes across the WAL and the block allocator. Two of the roadmap's premises
named the wrong thing again — and one of the four cost **three measurement
attempts, two of which measured nothing and a third whose instrument pointed
backwards**. That last part is the most useful thing in this section.

### 9a · a WAL frame's header was written BEFORE its payload

A frame is a 24-byte outer header plus a payload. The header is what makes the
slot visible to the replay iterator — it decides "there is a record here" from
`seq != 0` — and the CRC covers **only the payload**, so those 24 bytes are
unprotected. Written header-first, a cut between the two writes left a header
with plausible `seq`/`kind`/`len` over a payload that was never written: a record
asserting something that never happened. Payload first, header last: now a cut
leaves a payload nobody can see, the scan stops clean, and the next append
overwrites it.

**Two of the three attempts to measure this measured nothing.**

- `kill -9` at a random instant. The window is one virtio round-trip, microseconds
  wide. Three cuts across ~180 files each hit it zero times, so the crash gate
  passed **identically against both frame orders** and demonstrated nothing.
- The second attempt zeroed nothing. `truncate -s 528M` on a file already that
  size is a no-op, so the WAL region kept its contents across builds and was
  FULL — `capacity exhausted` on every append, no frames to tear, and a gate that
  passed trivially in both directions again.
- The third used a deterministic injector (`-DSotOsWalTearNth=N`, which halts
  between the two writes) plus a `dd` zeroing of the region. That produced the
  difference, on the same image, cut at the same `seq`:

```
DESPUÉS (header last)   replay applied 2 records · torn 0 · last_seq=5 cursor=281020280
ANTES   (header first)  CRC mismatch · skip torn record · off=281020280 seq=6 kind=0x7
                        replay applied 2 records · torn 1 · last_seq=6 cursor=281021128
```

**And two of that gate's own assertions were broken, both toward a false
reading.** `MONTA` could never pass: `boot()` did not pass `-netdev`, so the
marker it required (`N2 inbound LISTEN`) is never emitted — it reported FAIL
against both orders while looking at nothing. Worse, the injector re-fired on the
reboot **asymmetrically**: the reboot re-runs the same workload and reaches the
same `seq`, but only under the NEW order, because under the old one the header
survived, the cursor moved past it and `g_wal_seq` was already at 7. So the
*defective* order was the one that booted to completion. Read off the summary
line alone, the instrument pointed backwards.

`wal_tear_point()` now arms only when the WAL was empty at mount — a decision the
replay makes before any append can change it — so the first boot is the only boot
that can cut, both orders reboot to completion, and the only surviving difference
is whether the replay reports a torn record. That is the assertion.

A fourth run was still needed: the arming message started with the same `TEST
TEAR` prefix the gate greps to detect the cut, so the wait loop matched the
*mount-time* line and killed QEMU a second after mount — a kill at an arbitrary
instant, which is precisely what the injector exists to replace. The marker is
now `TEAR-ARM` and the gate anchors on the full phrase `halting between the two
writes`. With that, every assertion but the one under test passes identically in
both legs:

| leg | CORTÓ | UN-TIRO | MONTA | SIN-TORN | rc |
|---|---|---|---|---|---|
| DESPUÉS · header last | at frame seq=6 | ✓ | ✓ LISTEN | **0 torn** | **0 PASS** |
| ANTES · header first | at frame seq=6 | ✓ | ✓ LISTEN | **1 torn** | **1 FAIL** |

Four attempts, and three of them were measuring the instrument rather than the
defect. Each failed green looked exactly like a real one.

### 9b · deleting a file never returned its blocks to the bitmap

The roadmap said "the bitmap is not reset when it should be". The opposite: the
bitmap resets correctly on format, reads back correctly on mount, and
`sotfs_blk_free` is correct and already unit-tested. What never happened was the
free. `sotfs_free_file_storage` cleared the in-memory mapping and threw
`disk_blk` away, so the allocation bit stayed set forever.

A leak, not corruption — no in-use block is ever marked free — but a permanent
one: the data heap only ever shrinks, and a guest that writes and deletes in a
loop eventually cannot write at all. A real Linux does not run out of disk
because you deleted things, so this is a tell as well as a bug.

And it was the common path, not an edge case. `sotfs_blk_free` had exactly ONE
caller in the tree (`sotfs_free_block`), which had exactly ONE caller (the SSH
session reap on disconnect). `rm` at tier 0, `rm` inside a session, every
`O_TRUNC`, every delete-on-last-close — all of them arrive at
`sotfs_free_file_storage` and leaked. The path that did work already carried the
comment explaining what the other was missing.

### 9c · the WAL's append cap was the end of the DEVICE, not of its region

Also not where the roadmap pointed: the partition guards exist and are good in 5
of 6 regions — a per-binary check in the binstore, four guards in the sysroot,
seven `_Static_assert`s forcing the image to tile with no gap and no overlap. The
packer's comment even records that this class of defect happened once and was
closed ("chocodoom ran 60 MiB into the sysroot and its tail came back as
`mtio.h`").

The one missing guard was `sotfs_wal_append`, which took its cap from the
*backend's* capacity — 528 MiB, the whole image — while the WAL region is 4 MiB
ending at 272 MiB. The cursor could walk out of the WAL and into the data heap
behind it. The twin route (`sotfs_wal_log_payload`) had always used the region
end: the two append paths disagreed and only one was right.

Both terms now, in both routes — `min(region end, device capacity)`. The device
term is load-bearing on the 64 KiB RAM fallback: drop it and an append there
passes this check and fails inside the backend instead, losing the
`WAL_FULL_DROP` audit event and its triage line.

### 9d · `sotfs_wal_flush()` did not flush the thing that holds the data

It invoked the storage backend's `flush`, which on virtio-blk is a stub — feature
negotiation is skipped, so `VIRTIO_BLK_T_FLUSH` is never sent — while
`sotfs_blk_flush`, which writes back the block cache, was never called. The
function named after the durability boundary did not reach the data. It now calls
both.

> **The half of this sentence about the stub was read backwards for months.**
> "`VIRTIO_BLK_T_FLUSH` is never sent" is true and was taken to mean the data
> might be sitting in the host's cache. Measured, it means the opposite · see
> *Durability is an accident here* below. The block-cache half of the fix
> (`sotfs_blk_flush`) was real and stands.

### 9e · the log said the record was journalled when the append was rejected

All 8 per-kind emitters append, discard the return value, and print their
`[wal] tx=… kind=…` line unconditionally. Same family as 9a — a record asserting
something that never happened — except here it is not the WAL but the operator's
evidence, which is where every gate in `tools/` reads from. Combined with the
open item below, this means that once the WAL fills, all 8 lines keep looking
exactly like a healthy run's while nothing whatsoever is recorded.

The success line is byte-for-byte unchanged (the tag is the empty string), so
nothing that greps it moves; the failure is marked in place rather than asserted
and then retracted on a following line.

### 9f · the full-WAL announcement drowned the log that was supposed to report it

Both append paths printed a line **and** emitted an audit event on every rejected
append. Since the WAL never wraps, the first rejection is the last state it will
ever be in — so both grow without bound against a condition that no longer
changes.

It destroyed the evidence, measured: **33 of the 112 lines** of a smoke run's
serial log were that one line, and `just smoke` pipes the suite through
`tail -5`, so the recipe's five surviving lines were five copies of it and none
of the suite's results. That is worse than silence: the log was loudest exactly
where it was least informative.

Now announced once — with what "exhausted" does not tell an operator, namely that
it does not recover and that the guest sees nothing wrong meanwhile — with the
rest counted and the total reported at `sotfs_wal_flush()`, the one function that
claims to be a durability boundary. The audit event fires once too: the anomaly
ring is bounded, so thousands of identical events push the real ones out. And
replay now prints region occupancy with a WARN from 90%, because otherwise the
only signal arrives after the fact.

### Still open

- ~~**The WAL never wraps and never compacts**~~ · **DONE in §10g**, which
  also made it loud. The description below is kept because it is what the defect
  looked like from the inside, and because the reasoning about frame sizes still
  sets the capacity of one half.
- **The original entry, for the record:** nobody noticed when it stopped.
  It is append-only with a monotonic cursor, `CHECKPOINT` only appends another
  record, and the region is 4 MiB. Once full, every append is rejected with
  `capacity exhausted` + a `WAL_FULL_DROP` audit event and journalling stops
  **permanently**.

  How many records fit depends entirely on the kind, and the spread is 12×:
  a `procd_mut` frame is 24 + 48 = 72 bytes (58254 of them fit), but a
  **filesystem** frame is 24 + `sizeof(sotfs_wal_record_t)` = 24 + 824 = 848
  bytes, so only **4946** fit. The 824 comes from the record carrying
  `name[128]`, `name2[128]` and `blob[512]` inline — and `blob` is **file
  content**: `apply_record`'s `WRITE` case calls
  `sotfs_file_write(g, fid, off, rec->blob, rec->blob_len)`. The data heap is
  therefore not durable state in its own right; it is a cache rebuilt from the
  WAL at mount, and every byte a guest writes must fit in these 4 MiB. There is
  no `_Static_assert` pinning that 824, even though it sets the capacity.

  The reason that is silent rather than loud: **all 14 filesystem mutation sites
  in `src/lucas/backends_sotfs.c` discard the WAL's return value** — `unlink`,
  `create_file`, `write`, `write_path`, `mkdir`, `rmdir`, `rename`, `install`.
  So with a full WAL the mutation still succeeds in RAM and the guest sees a
  perfectly normal filesystem; the divergence only appears at the next boot,
  when the graph is rebuilt from a WAL that stopped recording. The graph is
  RAM-only and reconstructed **entirely** from the WAL, so this is not a
  degraded journal — it is the store going read-only without telling anyone.

  Checking those 14 return values is *not* the fix on its own: a real Linux does
  not refuse `rm` because its journal is full, so failing the syscall trades a
  persistence bug for a bigger tell. The fix is compaction (the region holds a
  full history that a RAM-resident graph can re-serialize) plus one loud
  once-per-boot "persistence is off" signal instead of a per-append printf.

  **This is the tree's current state, not a future risk.** The dev image's WAL
  sits at 285212640 of 285212672 bytes — 32 bytes short of the cap — so a plain
  `just smoke` runs the whole suite against a box that journals nothing:
  `[procd] WAL snapshot · 0 proc_t record(s) durably logged`, and
  `[orch] POWEROFF · WAL checkpoint+flush · rc=-28`. It is also what made the
  second measurement attempt above pass against a WAL accepting no writes.

  The tree already works around it, which is how long it has been true: about
  **15 gates start with `rm -f build/images/sotfs.img`**, and `fs-gate.sh` says
  why in as many words — "fresh rebuild (rm sotfs.img → clean data region +
  WAL)". So the current answer to a full WAL is to delete the entire filesystem
  image. Note that zeroing *only* the WAL region is not a smaller version of that
  fix: the graph is rebuilt entirely from the WAL, so dropping it without the
  data region leaves every allocated block owned by nobody.
- ~~**`VIRTIO_BLK_T_FLUSH` is still not negotiated**, so the WAL does not
  survive the host losing power.~~ **The first half is true, the conclusion is
  backwards.** Measured: `features = 0` makes QEMU turn the host write cache
  *off*, so every write already reaches the platter. Durability today comes
  from not having negotiated anything. See *Durability is an accident here*.

## 9f · MEASURED · durability is an accident here, and nothing was watching it

The tree carried a TODO (`VIRTIO_BLK_T_FLUSH` not negotiated) and three notes
that all drew the same conclusion from it: the WAL survives a guest crash and a
QEMU kill, *but not the host losing power*. Nobody measured that conclusion. It
is backwards.

`storage_virtio_blk.c:287` writes `io_out32(0x04, 0)` · features = 0 · and offset
`0x00` (Device Features) is never read. With no features negotiated QEMU gets
neither `FLUSH` nor `CONFIG_WCE`, and at `DRIVER_OK` it **turns the host write
cache off**. With the cache off, every write goes to the platter.

### The measurement, in two parts, because one would not have settled it

`tools/blk-cache-probe.py` asks QEMU over QMP. Part one, `query-block`:

```
muestra TEMPRANA (invitado todavia no llego a DRIVER_OK):
  device=sd0 writeback=True  direct=False no-flush=False
el invitado llego a DRIVER_OK a los 7.43s:
  writeback=False direct=False no-flush=False
transiciones de writeback observadas: 3
```

The two samples are not redundancy, they are the control. The obvious objection
to a single sample is that `cache.writeback` might report the *configured*
`-drive` mode rather than the live `blk_enable_write_cache` · in which case the
number answers nothing. It changes during the boot, so it is the live one. (And
no gate in the tree passes `cache=` on the command line, so the backend is born
at QEMU's default, which is writeback. Something turned it off, and the only
thing that could is the guest's negotiation.)

Part two is the link that `query-block` cannot answer: *cache off* implying a
host `fsync` per write is QEMU block-layer internals, and this tree has no QEMU
source to read (`external/` has bearssl, kernel, lwip, musllibc, python,
seL4_libs, seL4_tools, sel4runtime, util_libs · no qemu). So measure the
consequence instead. Same boot, same workload (157 writes, 80,384 bytes), against
`cache=unsafe`, which tells QEMU to ignore flushes and FUA:

| | real | `cache=unsafe` |
|---|---|---|
| `writeback` after negotiation | False | False |
| `no-flush` | False | True |
| `flush_operations` | 0 | 0 |
| **cost per write** | **1945 µs** | **173 µs** |

**11x.** That is the host fsync, being paid, on every write. Two runs on
different days gave 10.6x and 11.3x.

### What this changes

**The stub is not a durability hole. It is what makes durability possible.**
Emitting `T_FLUSH` as-is would change nothing (everything is already on the
platter); negotiating the bit so it *could* be emitted turns writeback **on**, and
that dismantles three things at once:

- `wal.c:610-645` orders payload-before-header and justifies it with *"if the
  header landed, the payload already went down"*. That holds at device-completion
  level, and only *stays* true while the device is write-through. With writeback
  the host can flush them in either order and the torn frame is back.
- `backends_rwbinstore.c:122,131` writes through `vblk_write_block` bypassing both
  the WAL and the block cache, with no flush anywhere. It is protected today by
  this and by nothing else.
- Durability of any mid-session cut, which is currently free.

So the TODO is not a bug to fix. It is a **product decision**: ~10x faster writes
in exchange for boundary durability instead of per-sector durability. Taking it
means first adding a flush *between* the two writes of `wal_append` and another
between bytes and index in rwbinstore. The three durability boundaries that would
call it already exist (`main.c:6113` POWEROFF, `simreboot.c:87`,
`backends_sotfs.c:475`) · no new call site is needed.

### Why it needed a gate more than it needed code

Durability by accident is durability nobody is watching. **Nothing in the tree
would have noticed** if someone added an innocuous-looking feature bit and turned
the whole WAL into an empty promise. `wal-tear-gate.sh:108` and
`wal-torn-gate.sh:88` cannot see it: they kill QEMU with `kill -9`, and a dirty
host page survives a `kill -9` · it does not survive the power going out.

`just gate-blk-durability` pins all three legs, none of them deduced:

```
PASS · el invitado APAGA el write cache del host al negociar (True->False)
PASS · el invitado no manda ni un T_FLUSH (flush_operations=0)
   costo por escritura · real=1945.2us  cache=unsafe=172.7us  ratio=11.3x
PASS · cada escritura paga un fsync del host (11.3x contra el piso)
```

The third leg is the one that matters most: without it, `writeback=false` is a
field in a JSON blob. With it, it is a cost you can watch being paid.

### And the question the TODO was reaching for does have an answer · one level up

The disk is durable. That does not make the *system* durable, and the gap is
ours, not QEMU's.

A `BLKMAP` record says *"file X, offset Y, lives at disk block Z, and Z already
holds those bytes"* (`graph.h`, `sotfs_attach_block`). The record reaches the
platter during the append: `wal_append` writes through
`g_storage.ops->write_block`, **bypassing the block cache**. The bytes do not.
`sotfs_blk_write` (`blkdev.c`) marks a cache slot dirty and returns; they stay in
RAM until the next `sotfs_blk_flush`, which runs at three boundaries and nowhere
else.

So there is a window where the WAL **durably promises bytes the disk does not
have**. A cut there does not leave a torn frame — the record is intact and
validates — it leaves a replay that reattaches a block holding whatever was there
before. Silently, with nothing to detect it.

That is the reasoning. Here is the measurement, because the reasoning only says
the window exists, not how often anything is in it. `sotfs_blk_dirty()` answers
whether a block's bytes are still RAM-only; `sotfs_wal_log_blkmap` counts the
blocks it names that were dirty at journal time; `sotfs_wal_flush` reports it at
the one place in the file that claims to be a durability boundary:

```
[wal] orden · 225 bloque(s) nombrados por BLKMAP, 225 seguian sucios al
      journalar (100%) · este flush los baja
```

**100%.** Not a corner case, not a race that needs bad luck: it is the normal
path, every time. Every block the WAL names is RAM-only at the moment the record
promising it becomes durable.

What this does *not* say, so it is not over-read: the window closes at every
flush boundary, and a boot that reaches POWEROFF or `simreboot` cleanly has
nothing outstanding. The exposure is a host power cut **between** boundaries,
which is exactly the failure the original TODO was worried about — it was
pointing one layer too low.

Fixing it is cheap in one direction and not in the other. Flushing the block
cache before each `BLKMAP` append would close it and would also throw away the
whole point of the cache (measured above: ~1.9 ms per write, so a flush per
append is not free). The shape that fits what is already here is to flush **only
the blocks that record names**, before appending it — `sotfs_blk_dirty` already
identifies them. Not done here: this section exists so the next person is
choosing, rather than discovering.

## 9g · the serial has two writers and no arbitration

Found while diagnosing a gate that failed on one boot and passed on the two
before it. It was not a regression and it was not flakiness in the product: the
same log line comes out differently every boot.

```
boot7   [anomaly-ext] spawned · receiving on EP slot=8 · orch callback EP=9 ...
boot8                          receiving on EP slot=8 · orch callback EP=9 ...
boot10  [anomaly-ext] spawned · receiving aly_event_slot=8 callback_slot=9 ...
```

boot8 lost the prefix. boot10 lost the middle **and had another line's tail
spliced into it** — `anomaly_event_slot=8 callback_slot=9 procd_ep_slot=10`
belongs to `[orch] anomaly ready`, a different printf entirely.

So these are not dropped bytes. **Two writers are interleaving on the serial port
with nothing arbitrating between them**, and a line can come out as the head of
one and the tail of another. Structurally the same defect as the scanout's three
unarbitrated writers, on a device where nobody was looking for it.

It matters beyond cosmetics, because **the serial log is the evidence base for
every gate in this tree**. A spliced line is not just unreadable, it can be read
as a *different, valid* line. Any gate anchored on a single span of one line is a
coin flip, and this is very likely a contributor to the "non-deterministic
checks" this document has blamed on timing before.

Mitigated where it bit (`Path-D·anomaly-spawn` now asserts two alternative
anchors of the same line, since a splice eats one or the other but not both).
Not fixed: that means finding both writers and serialising them, and it deserves
its own measurement — starting with how many lines per boot are spliced, which
nothing counts today.

## 9h · replay failures: three fixes, none of which moved the number

Written up as a dead end on purpose. Three changes landed, each defensible on
its own, and the failure rate is where it started. The next person should begin
from the measurement below rather than re-deriving these.

### First, a method error that cost two wrong conclusions

Measured on the **reused** `build/images/sotfs.img` of a working tree, replay
looks nearly clean: eleven of twelve replays at `failed 0`. That reading is what
produced two false statements in this session — *"item 1 is much smaller than
recorded"* and *"the unlinks are all root-parented and replay fine"*. Both were
artefacts of a working image that had drifted into a favourable state.

On a **fresh** image (`rm -f build/images/sotfs.img`) the documented picture is
back, unchanged:

```
replay applied 833 records · torn 0 · failed 252     (30%)
replay applied 917 records · torn 0 · failed 168     (18%)
attach fallidos por razon · alias-repoint=5 alias-new=147
```

**Measure this on a fresh image or do not measure it.** The image you have been
carrying gives the most favourable state, not the representative one.

### The three changes, and what each was actually worth

`KIND_RENAMEP` · renames were journalled as `224:X.NEW → 224:X`, a numeric
parent that is not stable across replay. Real hazard, and it also closed an
atomicity hole the code documented without fixing: the POSIX clobber of the
destination went in a *separate* record, so a WAL that fills between the two
appends replays as "delete the destination, skip the rename". Worth keeping.
Failure count after: unchanged.

`BLKMAP` superseded guard · the self-sufficient branch resurrected a temp name
(`X.NEW`) with a fresh inode, which then lost a fight for a block it should
never have claimed. Now skipped when the path is gone *and* its blocks already
have an owner, and counted separately, because **superseded is not failed**.
Worth keeping. Failure count after: unchanged.

`KIND_UNLINKP` at the two live call sites · the record kind existed with a
comment in `wal.h` explaining exactly why, and of the three sites that delete,
only one used it (the Wine seeding, which this battery never runs: **zero**
`unlinkp` records in a whole boot). The other two used the numeric-parent form.
Worth keeping. Failure count after: **246/839 and 154/931 against 252/833 and
168/917 — noise.**

### What the failures actually are, unchanged from the original table

```
pide /probe                     ya es de fid=N en /var/lib/dpkg/info/hello.md5sums
pide /usr/.uprobe               ya es de fid=N en /usr/lib/apk/db/installed
pide /var/probe                 ya es de fid=N en /fontconfig/CACHEDIR.TAG
pide /gitrepo/.git/config.lock  ya es de fid=N en /gitrepo/.git/HEAD
```

### Why none of it helped, and the one measurement that decides the fix

Compaction does **not** replay history — `sotfs_wal_compact` writes a snapshot of
the live graph (dirs first, then files and their maps). So a *compacted* log
replays clean, and every one of these failures comes from the history that
accumulates **between** compactions. Fixing individual record kinds cannot help:
the records are each faithful, and replaying a faithful history block-by-block
is what conflicts, because only the *final* state is required to be consistent.

The open question is one bit, and it decides which of two fixes is right:

> **Is the failing record earlier or later in the log than the record that took
> the block?**

- If **earlier**: it is stale and should be skipped, which generalises the
  superseded guard to "blocks already owned → skip" regardless of whether the
  path resolves.
- If **later**: it is the more recent truth and should *win*, which means the
  attach has to evict the previous holder rather than refuse — a change to the
  never-alias guard, not to replay.

Nothing prints the winner's sequence number today, so this needs one instrument:
record, per disk block, the seq of the record that claimed it, and print both
seqs on an `alias-new` refusal. That is small, and it is the honest next step
— everything before it was guessing at which of the two situations we are in.

The third option, and possibly the cheapest: **compact more eagerly**, so the
uncompacted window stays short. Today compaction fires when the WAL fills; a
snapshot at every durability boundary would make replay-of-history rare rather
than making it correct.

## 9i · MEASURED · `NBSend` does not drop at random, it drops when rushed

> **This section replaces an earlier version of itself that claimed "the DNS
> canary loses about 8% of its alerts". That number was wrong, and the way it
> was wrong is the most useful part of this entry — see *How the instrument
> lied* below.**

`sotnet_dns_anomaly_notify` reaches anomaly-ext through `seL4_NBSend`. The
choice is deliberate and sound (a blocking `Call` deadlocks when the DNS query
is driven by a captive orch), but `NBSend` delivers **only if someone is blocked
on the endpoint at that instant**, and that consequence was never written down.

### What is actually true, counted on normalised logs

| | delivered |
|---|---|
| spaced sends | 22 / 23 |
| second of a back-to-back pair | 0 / 2 |
| **the data path** (UDP:53 interceptor) | **6 / 6** |

So the transport is not lossy in the way "8%" suggested. It loses when it is
**rushed**: two notifications sent one after another are one delivery and one
drop, near-deterministically, because the receiver is still processing the first
and is not back in `Recv`. A `seL4_Yield()` between them is enough — with it,
18 of 18.

That is a sharper and more actionable property than a loss percentage, and it
generalises: **any site in this tree that emits two `NBSend` notifications in a
row is losing the second one.** Nothing counts them today.

The one spaced send that did drop (1 of 23) has no explanation here. It is real
— it is absent from the normalised log, not just the raw one — and it is the
residual worth watching.

### No, this does not justify replacing the transport

The obvious fix — carry the alert on a **notification** plus a shared ring, so
delivery needs no blocked receiver — was the plan until the numbers came in. It
would add a notification object and a shared frame to the capability graph, for
a path measured at 6/6 on the leg that matters. **Not justified by anything
measured.** What would justify it: a spaced-send loss rate that stays above
noise across a larger sample, or a data-path drop, neither of which was seen.

### How the instrument lied, which is the part worth keeping

The first three numbers in this investigation — 8%, then 38.9%, then 16.7% —
were all produced by counting markers with `grep` on the **raw** serial log.
The serial splices ~200 lines per boot (§9g), and a spliced
`[anomaly-ext] DNS HIT` does not match a pattern that asks for its prefix. So
the measuring script was defeated by exactly the defect documented one section
earlier, by the same person, on the same day, who had just built
`tools/serial-normalize.py` for it and then did not use it.

Counted on normalised logs, the same runs give 18/18.

**Rule that follows: any measurement that counts serial markers runs on the
normalised log.** The smoke suite does this now; ad-hoc scripts must too, and
this is the reason.

## 9j · MEASURED · the musl dynamic loader faults, and nothing stops it

Found while checking whether `just demo-ssh` — the SSH deception demo, and the
strongest thing we have to show anyone — actually passes. It does, and this is
what was making it look like it did not.

```
FULL  run 1     deceived=1 contained=1 recorded=1 faults=1 · INCOMPLETE (64 VMFault)
FULL  runs 2-6  deceived=1 contained=1 recorded=1 faults=0 · PASS       ( 0 VMFault)
LEAN  run 1     deceived=1 contained=1 recorded=1 faults=0 · PASS       ( 0 VMFault)
```

> **The first version of this section showed only rows 1 and 3 and read them as
> "FULL fails, LEAN passes". That was one run of each presented as a rule.**
> Five more FULL runs all passed. The fault is **intermittent — once in six**
> — not a property of the FULL battery. Same mistake shape as the tls13
> conclusion earlier the same day, where the control run at least got done
> before concluding.

The three narrative legs are identical in every run. The only thing that ever
differs is whether the fault below shows up.

**One · a dynamic binary faults in the musl loader.** `faultIP=0x1400636c8` is
`interp_base + 0x636c8` — inside `/lib/ld-musl-x86_64.so.1`, mapped at
`0x140000000`, loading a PIE at `0x100000000`. The faulting instruction is
`mov r8d,[rcx]` with `rcx = 0xfffffff9730c0778`, a garbage pointer: the loader is
walking something with a bad address. FULL builds only, in `slot=0`, while the
SSH session lives untouched in `slot=1`.

Which demo step owns it is **not** established. The obvious reading of the log is
not to be trusted: `[gnu]` and `[glibc]` lines interleave (two PDs, §9g), so
attributing by reading is exactly what cannot be done here. That attribution is
the next measurement, not a conclusion.

**Two · ~~there is no fault-loop cap~~ — WRONG, and the way it was wrong is
worth more than the claim.** There is one: `VM_FAULT_CAP_INITIAL = 64`
(`lucas/fault_loop.c:99`), and at zero it suspends the client with
`exit_code = 139` and a clear line. The 64 faults plus one `code=139` were the
cap **working**. The absence was asserted from `grep fault_count|faults++|
MAX_FAULT` returning nothing — a search by NAME, which is exactly the mistake
this tree already has a note about.

What *is* true: the cap counts **any** fault. That is right for faults that
make progress — demand paging, lazy mapping: each one resolves something and
the next lands elsewhere — and expensive for faults that do not. Here all 64
had identical `rip`, `rsp`, `rbp`, `rax`, `rdi`, `rsi`, `rdx` and `rcx`: 64
retries of an instruction already known to be stuck, each with its register
dump.

Repeating `(rip, addr)` exactly is proof of no progress: had the handler
resolved anything, the next fault would land elsewhere. `fault_loop.c` now
declares no-progress after **4** identical faults and suspends with the same
`139`, naming the address. Four, not one, so a box that genuinely was
advancing does not get killed for a coincidence. The 64-cap stays for the
progressing case.

The saving is not cosmetic: the log is the evidence base for 56 smoke checks,
and 60 lines of the same nothing is 60 more chances for a splice to land on
something that mattered.

### What was done

`tools/demo-ssh.sh` **warns** when the images are FULL and names the risk. It
used to *refuse*, which was written when the evidence was one failing run; at
one-in-six, refusing outright is heavier than the evidence supports and would
just annoy someone who happens to have built FULL. It does not rebuild by
itself either — a surprise rebuild is expensive.

**The no-progress detector below has never executed.** It compiles, the suite is
green with it (56/0/0), and the path it adds has not run once — the fault has
not reproduced since it was written. That is the whole of what can be claimed.

The loader fault itself is not fixed, and its attribution is still open.

## 10 · FIXED · the WAL journalled content instead of a history

The block started as "add compaction". Measuring first showed compaction was the
wrong target: the WAL was not filling because it lacked a way to reclaim space,
it was filling because **it stored the wrong thing**, and the same root cause was
also leaking the data heap and silently truncating every file over 512 bytes.

Nothing here is asserted from reading alone. Every number below came off a boot.

### 10a · the record carried file CONTENT, and capped it at 512 bytes

`sotfs_wal_record_t` ends in `blob[SOTFS_WAL_MAX_BLOB]` with `SOTFS_WAL_MAX_BLOB
= 512`, and all three emitters clamp to it:

```c
uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
memcpy(r.blob, content, n);
printf("... kind=install path=%s len=%u\n", path, len);   /* len, not n */
```

The log reports the length it was *given*, not the length it *stored*. A normal
boot already emitted `len=72410` and `len=62214` records holding 512 bytes each.

**The bytes were never the WAL's to carry.** `sotfs_file_write` puts every 4 KiB
page on the block device (`sotfs_blk_write`, `src/sotfs/io.c`) — the comment
there says so outright: *"The 4 KiB data lives on sotfs_blkdev now, not in
blocks[].data"*. What was never durable is the 20-byte `sotfs_block_t` mapping
that says which disk block belongs to which file at which offset. That lives only
in the RAM-resident graph, which is rebuilt from the WAL each boot.

So the WAL was journalling a redundant copy of the data — badly, capped — instead
of the one small thing that was actually lost.

`SOTFS_WAL_KIND_BLKMAP` inverts it. A 12-byte entry covers a 4 KiB block, so one
frame carries 42 of them: **172 KiB of file per frame against 512 bytes**. The
emitter *splits* across frames rather than clamping — a map that lost its tail
would restore a file with holes, which is worse than a short file, because a
short file at least looks short.

### 10b · replay allocated fresh blocks, orphaning the ones that held the data

`sotfs_blk_alloc` takes the lowest clear bit. The bitmap **persists**; the graph
that named those blocks does **not**. So replay rebuilt every file into new
blocks and left the previous boot's marked-used with nothing referencing them —
nothing could even unlink them, because the only thing that could name them was
gone. The orphaning happened at replay, not at delete.

`sotfs_attach_block` reattaches instead, and `sotfs_blk_mark` claims a specific
block idempotently (on a normal reboot the bit is *already* set; re-counting it
would have lied to `statfs`).

### 10c · four more holes, each of which made the record above unreplayable

Fixing the record exposed the rest, one measurement at a time:

- **`sotfs_mkdir_p` journalled nothing.** It created directories with
  `sotfs_rewrite_mkdir` and never touched the WAL, so a path-keyed record beneath
  one of them could not resolve its parent. Now `sotfs_rewrite_mkdir_p` at graph
  level (the replay needs the *same* walk to apply a `KIND_MKDIRP`, and two
  copies of "create the missing components" are two chances to disagree).
- **Numeric `parent_id` keys.** `sotfs_alloc_inode` hands out `slot+1` scanning
  from a hint, so any boot that unlinked something renumbers and the record names
  the wrong parent: `apply FAILED kind=0x2 rc=-3 name=apk`. The root's id is the
  one exception and stays fine.
- **Deletions were not journalled at all.** `lazy_init` removed four `.enc` twins
  with a direct `sotfs_rewrite_unlink`. A log with creations and no deletions is
  not a history, it is a list of things that were once true.
- **Paths were mount-relative in a global-root namespace.** This was the big one.
  `sotfs_mount_make_root("var")` makes a `/var` node under the global root, and
  ops under that mount resolve with `sotfs_resolve_path_from(g, mount_root, p)` —
  so `/lib/dpkg/status` *means* `/var/lib/dpkg/status`. The WAL stored the
  relative form and replay resolved from the global root. **A path key is only
  stable if it is absolute in the same namespace.**

### 10d · reattaching made an unfaithful log dangerous, not just wasteful

Worth stating on its own, because it was a regression introduced by the fix and
caught only by instrumentation added alongside it.

Once replay reattaches, a deletion missing from the log replays as a
*resurrection*, and the resurrected file is handed a block that now belongs to
someone else. Two files, one 4 KiB page, writing either corrupts the other.
Before block maps this was impossible — replay rebuilt into fresh blocks, so a
resurrection wasted space instead of colliding.

It showed up as `live=64` against `used=63`: the graph naming more mappings than
there were bits set, which is arithmetically impossible without aliasing.
`sotfs_attach_block` now **refuses** a block another mapping already names,
whatever the log says, so the case fails loudly instead of corrupting quietly —
and the four deletions are journalled, which is the actual fix.

### 10e · the measurements, and the instruments that made them possible

None of this was visible at the start. Each number needed a counter that did not
exist:

| instrument | what it exposed |
|---|---|
| `used=… inherited` on the boot line | the leak at all (before: no boot printed a block count) |
| `post-replay` / `post-init` brackets | that the leak had **two** causes, not one |
| `orphaned=` | a leak measured **inside one boot**, no reboot arithmetic |
| `aliased=` | the corruption regression, from `live > used` |
| `failed N` in the replay summary | records that parsed and then failed — dropped silently before |

The result, on three boots of one image with the guest idle:

```
                          orphaned/boot   aliased   replay failed
before                          62            0          —
+ blkmap on writes              62            0          —
+ blkmap on installs            28            0          7 → 27
+ mkdirp, self-sufficient map    0            1         10 → 29
+ alias guard, journalled rm     3            0         31
+ mount-qualified paths          0            0          0
```

`tools/heap-leak-gate.sh` boots the same image three times with a clean shutdown
each and asserts the inherited block count does not move. It FAILED at 62 and
PASSES at 0 — it discriminates in both directions, which is the only kind of
green worth having here.

**Its first version did not.** It read `used=0` three times and reported PASS:
`poweroff` never reached the guest, because sotshell's idle loop consumes the
first serial byte to enter its console, so `poweroff` arrived as `oweroff` — and
with no clean shutdown the block cache never flushed. The gate did not assert its
own shutdown. It does now.

### 10f · FIXED · the wine prefix seeded 3 MiB and journalled none of it

`lucas_seed_baked_wineprefix` emitted **zero** `sotfs_wal_log_*` calls against
five kinds of mutation: the `mkdir` of `/.wine` (mode 0700), an unlink and a
create per hive, and the `sotfs_file_write` of the hive bytes. It used the plain
`sotfs_file_write`, not `_mapped`, so it could not even report which blocks it
had used — there was nothing to journal *in principle*.

**This is the case that separates the two ways of journalling less ambiguously
than anything else in the tree.** `system.reg` is 3045115 bytes. Under the old
scheme, storing it would have needed `3045115/512 = 5948` records at 848 B =
**4.8 MiB — larger than the entire 4 MiB WAL region**. It was unjournallable by
construction. As block maps it is 744 mappings at 42 per frame: 18 records.

Fixed by routing it through the path-keyed machinery — `mkdir -p` (carrying the
0700 it asked for, not the 0755 the helper used to force), a new `KIND_UNLINKP`
for the overwrite, and `_mapped` + block maps for the bytes. No create record:
the block map makes its own path.

Two things fell out of measuring it that were not about wine at all:

- **The seeding now flushes.** `orch_handle_wine` goes from seeding straight into
  `orch_fault_loop`, a captive loop that does not return until the whole wine
  process tree dies — per the notes around it, an OOM or never. Until something
  else powers the box off, those 3 MiB are not durable. A bulk seed followed by
  an unbounded handover is where a durability boundary belongs; its absence is
  also why the gate could not get a clean shutdown out of this path.
- **A byte written to the serial FIFO before the guest's serial is up is lost.**
  The first gate attempt saw `operator console = 0` with a `POWEROFF` present
  anyway — the idle timer had fired, not the command. Gates must wait for a late
  boot marker before writing.

`tools/wine-prefix-persist-gate.sh` seeds on one boot and reboots on the same
image:

```
SEMBRÓ     · system.reg 3045115 bytes + los otros 3 hives
MAPEÓ      · 50 records kind=blkmap para /.wine
REENGANCHA · live=815 orphaned=0 aliased=0 · replay failed=0
```

`live` goes from 34 without wine to 815 — the ~752 hive blocks came back
**reattached**, and `failed=0` means the two records no normal boot exercises,
`KIND_UNLINKP` and `mkdirp`-with-mode, replay correctly.

Note the gate needs the subset staged (`tools/wine-stage.sh` +
`tools/wine-bake-prefix.sh`, both needing podman and network) and reports
INCONCLUSIVE rather than passing vacuously when it is absent.
- ~~**`VIRTIO_BLK_T_FLUSH` is still not negotiated**~~ · it is not, and that is
  what *gives* durability rather than costing it. Measured in *Durability is an
  accident here*; pinned by `just gate-blk-durability`.

### Still open

- ~~**Compaction still does not exist**~~ · **DONE in §10g.** The shape that
  landed is not the one surveyed here (stage at the image tail, commit, copy
  down): it is two halves inside the existing region with an epoch frame written
  last, which needs no third region and no reader to learn a new base offset.
- **The remaining unstable-key records.** `KIND_MKDIR`, `KIND_CREATE_FILE`,
  `KIND_UNLINK`, `KIND_RMDIR` and `KIND_RENAME` still carry numeric parent ids.
  They replay correctly *today* because their live call sites are root-parented
  or the block map now creates the path itself, but that is a property of the
  call sites, not of the format.


### 10g · FIXED · the WAL never wrapped and never compacted

**What it was.** Append-only, monotonic cursor, 4 MiB, and `CHECKPOINT` only
appended another record. A filesystem frame is 24 + 824 = 848 bytes, so 4946
fit, and a full battery writes about 740. Six or seven boots on one image filled
it, and from then on **every** append was rejected — for the life of that image.

Silently, because all 14 mutation sites in `backends_sotfs.c` discard the WAL's
return value: the mutation still happens in RAM and the guest sees a perfectly
normal filesystem. The graph is RAM-only and rebuilt **entirely** from the WAL,
so this is not a degraded journal, it is the store going read-only without
telling anyone — and the divergence only appears one boot later.

**The idea.** The WAL is a history; the graph is what that history means. Once
the graph is in RAM the history is redundant — a few dozen records re-create it
exactly. Compaction is not garbage collection; it is re-serialising the meaning
and throwing the derivation away.

**Why it cannot be done in place.** A crash midway through rewriting leaves a
new prefix followed by old records that still parse, and that replays as a graph
which never existed. So the region is two halves. The compacted image goes into
the **inactive** half and becomes current only when a single epoch frame lands at
its start, written **last**. The epoch slot is **zeroed first**, so a crash
anywhere in between leaves that half headerless (generation 0), the previous half
stays current, and the outcome is a consistent *older* graph rather than a
mixture of two. There is no in-between state.

Selection at mount reads the first frame of each half. No epoch frame anywhere
means a legacy image, which is treated as one log over the whole region — exactly
what it is — and normalised by a compaction that runs the instant its replay
finishes, which is the one moment the history is fully understood and nothing has
been appended on top of it.

**What gets written.** Directories as `MKDIRP`, files as `BLKMAP`. Nothing else
is needed, and that falls out of §10a-d: `BLKMAP` carries *where the bytes are*
rather than the bytes, and it is self-sufficient — it creates its own path — so a
file with no blocks comes back from a record with zero entries, and no
`create_file` record is required at all. Both kinds are keyed by **path**, which
means the same thing in both boots; the numeric-parent kinds could not be used
here for the reason §10c documents.

**Measured, four full-battery boots on one image:**

```
boot 1  legacy log · normalising into the half scheme
        COMPACTED · gen=2 half=1 · 0 record(s) for 0 inode(s)
boot 2  region 867408/2097152 bytes used (41%)          replay applied 1002
boot 3  region full on append
        COMPACTED · gen=3 half=0 · 387 record(s) for 387 inode(s)
                    2096784 -> 328224 bytes used
boot 4  region 380016/2097152 bytes used (18%)          replay applied 402
```

2 MiB of history collapses to 328 KB of meaning — 6.4x — and `NOT-LOGGED` is
**0 on every boot**, where before it was 740 and rising. The compacted image is
16% of a half and a battery adds ~41%, so compaction runs about every other boot
with no thrashing. Halving the per-generation capacity is the price, and it is
repaid several times over by not storing the derivation.

**The gate, and why it had to be written this way.** `tools/wal-compaction-gate.sh`
(`BOOTS=8`). About **15 gates in this tree start with `rm -f
build/images/sotfs.img`** — correct for what each of them measures, and also the
reason this survived so long: the whole suite runs against freshly-born images,
which is the only state in which the defect does not exist. This gate deletes the
image **once** and then reuses it, which is what a real machine does.

Its assertion is content, not a log line: a file written in boot N must be
readable in boot N+1. "PERSISTENCE OFF did not appear" would be an assertion
about a printf, and a printf can stop being emitted.

**The non-FS history rides along, and that was nearly a worse defect than the
one being fixed.** Compaction re-serialises the file graph, which is right for
filesystem records: the graph is what that history *means*. The other kinds are
not derivable from anything. Anomaly events, synth-net events and procd
mutations are history, and `sotctl replay-export` walks those very frames to
produce the attacker timeline. Measured, one full battery writes **242
`anomaly_ev` records**; a compaction that only rebuilt the graph would have
silently destroyed the forensic record of a deception OS at every wrap.

They are carried verbatim, newest-first-fit, bounded to **half** the new half's
free space so history can never crowd out the writes the region exists for, and
what aged out is reported as a number:

```
COMPACTED · gen=3 half=0 · 387 record(s) for 387 inode(s)
            673 non-FS carried, 0 aged out · 2096784 -> 360816 bytes used
```

The carry costs 32 KB on a 328 KB image. One case is deliberately partial: a
LEGACY log spans the whole region including the half being written into, and
reading frames out of an area being overwritten reads garbage, so the scan stops
where the target half begins and says how many frames that put out of reach. It
happens once per image, on the one boot that normalises it.

#### What compaction found on its way in: the never-alias guard had a door in it

The first boot that replayed a compacted image reported `aliased=1`, and the
next `aliased=2`, where every boot before it had reported 0. Two files sharing
a 4 KiB page is the failure §10d added `sotfs_attach_block`'s never-alias guard
to prevent, so the obvious reading was that compaction serialises the graph
wrongly.

It does not. A count says corruption happened and not between what, so the
counter was made to **name the colliding pair**:

```
[sotfs] ALIAS disk_blk=65 · fid=305 off=0 len=6 AND fid=410 off=0 len=131
[sotfs] ALIAS disk_blk=43 · fid=298 off=0 len=6 AND fid=382 off=0 len=4096
```

Two different files, same disk block, both at offset 0 · the shape of a block
that was freed and handed out again while a record still named it. And the
guard has a door: its **idempotent branch** re-points an existing
`(file_id, offset)` mapping at whatever `disk_blk` the record names, without
asking whether anyone else already names it. Any record that happens to hit a
pair the graph already has walks straight past the check below it.

Compaction did not create that hole; it widened the window onto it, by keeping
the pre-compaction state in a record instead of letting a later record for the
same file overwrite it. The fix is in the guard, not in compaction: the
never-alias rule now applies on that branch too, and re-pointing at the *same*
block stays allowed because that is the ordinary idempotent case.

Measured after: `aliased=0` on every one of eight boots, including the boot
that first replays a compacted image, where it used to appear.

**The eight-boot run, which is the assertion:**

```
arranque 1 · 1008 registros logueados · 0 descartados     aliased=0
arranque 2 ·  745                       0                aliased=0
arranque 3 ·  740                       0   <- compacta   aliased=0
arranque 4..8 · ~199 cada uno            0                aliased=0
```

The old region filled at six or seven. Every gate re-run after: bootstrap-wire,
io-authority, sotbox-cap and compositor-map all PASS, smoke at the documented
baseline modulo one of the three known flakes.

**One environment note, because it cost two runs, and the cause was not where
it looked.** On the development host `/dev/kvm` intermittently appeared as
`root:pcscd(991) 0660` instead of `root:kvm(36) 0666`, and QEMU then failed
with *Could not access KVM kernel module: Permission denied* part-way through a
multi-boot gate.

Everything about it pointed at udev, and udev was innocent.
`50-udev-default.rules:116` says `KERNEL=="kvm", GROUP="kvm", MODE="0666"`;
`udevadm test` confirms it decides *Set group ID: 36* / *Set mode: 0666*; and 30
consecutive `udevadm trigger` runs left the node correct 30 times out of 30.
Nothing in `udev/rules.d` or `tmpfiles.d` mentions `pcscd`, and `pcscd.service`
is not running.

**WSL2 runs every installed distro in ONE lightweight VM, with one kernel and
one devtmpfs.** `/dev/kvm` is a single shared node -- there is no per-distro
copy -- so the last distro to start stamps its permissions on all the others.
This host has Ubuntu (the default), Fedora, arch and kali, and the two disagree
on two things at once:

| | rule | `kvm` GID |
|---|---|---|
| Fedora | `GROUP="kvm" MODE="0666"` | 36 |
| Ubuntu | `GROUP="kvm" MODE="0660"` | 991 |

GID 991 in Fedora is the `pcscd` group -- the same number, a different name.
That is the whole mystery: Fedora was rendering *Ubuntu's* kvm GID through
*Fedora's* group database, and 0660 without membership is what took KVM away.
Confirmed by starting Ubuntu deliberately (`getent group kvm` there returns
991) and watching three repairs land in Fedora's journal as it happened.

Fixed in two layers, both verified, both in `tools/host/`:

- **at the source** · a `MODE="0666"` override in Ubuntu, after which its GID
  stops mattering. With Fedora's daemon *off*, restarting Ubuntu now leaves
  `991:666` and QEMU opens KVM fine.
- **as a belt** · a one-second daemon in Fedora that restores `kvm:0666`,
  covering arch and kali (which would do the same if started) and any distro
  added later. Measured repair latency 450-940 ms. A one-*minute* timer was
  tried first and its hole was measured live: the check passed at 13:17:54 and
  QEMU was failing by 13:18:5x.

The daemon is silent unless it acts, so it doubles as the instrument: lines
from `journalctl -t sotos-kvm-perms` say when another distro last touched the
node. The multi-boot gates also chmod immediately before each launch, which
keeps them working on a machine where none of this is installed.

**Still open here:** the mutation sites still discard the WAL's return value. That
is now a much smaller hole — journalling does not stop — but a single failed
append is still invisible to the caller.

#### Measured · a filled WAL stops journalling forever, and hides it behind a prefix

The open item above is compaction. What it costs is now a number rather than a
prediction. `sotfs.img` persists across boots and the WAL neither wraps nor
compacts, so after enough runs it is simply full — and from then on **every**
record is dropped, including the first transaction of the boot:

```
[wal] init · backend capacity=553648128 bytes · WAL offset=2810
[wal] capacity exhausted · offset=285212640 len=72 cap=285212672
[wal] NOT-LOGGED tx=1 kind=blkmap path=/welcome entries=1 records=1
[wal] PERSISTENCE OFF · 986 record(s) dropped since the WAL filled
```

`tx=1` is the *first* transaction. Nothing after it is durable either.

The second half is a gate hazard already recorded once in this document: the
dropped-record line is the logged line with a marker inserted, `[wal] tx=N` →
`[wal] NOT-LOGGED tx=N`. The smoke check for the WAL emitter greps
`\[wal\] tx=[0-9]+ kind=(install|blkmap)`, which requires `[wal] ` immediately
followed by `tx=`. So the one check that would have reported "this machine has
stopped journalling" reports MISSING instead, and reads as an ordinary flake.

Confirmed by A/B rather than inference: with the accumulated image the suite is
`28 passed, 25 failed` with `sotFS-γ·wal` newly missing; `rm -f
build/images/sotfs.img && just build` and re-running gives `29 passed, 24 failed`
with **no** new failing name. The suite was reporting a state of the disk, not a
change in the code.

## The smoke suite was reporting a state of the tree, not the tree

It ran 53 checks and **24 failed on every run**. The advice recorded here was
to compare the *set* of failing names rather than the count, because three of
them were nondeterministic. That advice was right about the flakes and wrong
about everything else: nobody had ever audited the 24, and with that many
permanent reds a real regression has nowhere to show.

Audited against a full-battery boot, one check at a time. **None of the 24 was
a product defect at the time it started failing.**

### What they actually were

**Eight were assertions the product had outgrown.** `L5·profile` demanded
`UBUNTU` while the battery runs `ALPINE` · it asserted a *choice*, not a
capability. `sotShell·ls` wanted `8 entries`; there are 16. `LIBC·graph-cap`
pinned `inodes=64 edges=128 blocks=1024` against a graph now at
`1024/2048/49152` · and its own comments record it being re-pinned **twice**
before, each time leaving a "SUPERSEDED by ... below" note. `RWBIN·wal-offset`
pinned a WAL address that has moved four times. A smoke check that pins a
capacity rots at every bump by construction, so those now assert the *shape*
and a dedicated gate can own the number.

One of the eight is worth its own line: `sotFS-ζ·install` demanded the literal
`AKIAFAKECANARY0SOTOS`. The bait is `AKIA5XK7QJ3NVB8TPLM2` now · **the product
got better and the check stayed**. A honeypot credential whose value reads
"FAKE CANARY" is a tell. It asserts the *shape* of an AWS key now, which is
what makes the bait credible.

**Two were not flakes in the product, they were flaky patterns.**
`Path-D·anomaly-spawn` and `PROCD·alive` are on the "nondeterministic" list
here. Neither process is unreliable. `[procd] alive · ep=` and `[procd] abi vN`
are two consecutive `printf`s (`procd/main.c:156` and `:159`) and, measured, the
second arrives while the first is lost · the serial tears wherever it likes in
early boot. Both now anchor on a short distinctive token instead of a long
phrase or two anchors separated by `.*`.

### And then the reason half of them could never pass

Fourteen asserted paths the run does not drive · the Tier-2 malware triple, the
synth redirect, the DNS tripwire. Which raised the obvious question, since
`FULL("validate")` **is** in the scripted battery.

It was in the array and it never ran. The battery executed entries 1-29 of
~60 and then stopped, and the boot printed `scripted demo complete` anyway.

The loop ends with `if (ret < 0) break;`, commented *"quit returned -1"*. Quit
does not return -1; it returns `SOTSHELL_QUIT_SIGNAL` (-255). So **any**
command returning negative truncated the battery. Entry 30 was
`dns install operator-c2.example. 192.168.99.7`, and it was rejected with *bad
IP format* against a perfectly valid address, because:

```c
if (strncmp(args, "install ", 6) == 0) {   /* "install " is EIGHT chars */
    const char *domain = args + 6;        /* lands on the last two l's */
```

The domain parsed as `"ll"` and the IP argument received
`"operator-c2.example."`. **One off-by-two silently killed the second half of
the demo battery** · `dns lookup`, `synth-trigger`, `stage7-demo`, `tls-probe`,
`validate`, `soak`, `fork-bomb`, `churn`, `hello-dyn`, `doom` · and with it the
coverage of 14 checks, for long enough that they were written down as suite
noise.

Both halves are fixed: the offsets derive from `sizeof(...) - 1` so they cannot
drift again, and only `SOTSHELL_QUIT_SIGNAL` breaks the loop · any other
failing step is **counted and named**, and the battery keeps going. Measured:
the boot log went from **31,547 lines to 92,747**.

### Not exercised is not failed

A check may declare a precondition with `@@`. If its marker is absent the run
never drove that path, and the check reports **not exercised** instead of
MISSING · the same discipline as `tools/compositor-map-gate.sh`, which refuses
a verdict when no client drew anything. It is not an excuse: if the path *is*
exercised and the marker is absent, that is still a failure.

### Where it stands

```
antes:    29 passed, 24 failed
despues:  45 passed,  1 failed, 5 not exercised
```

The five not exercised are silenced-mode (no Tier-1 box in this battery), a UDP
sendto (no UDP client), and the DNS tripwire HIT (the `dns` step runs, but
nothing looks up a canary domain).

### The one real finding: a detector that cannot fire

`sotFS-θ·trigger` was the only permanent red that was **not** a stale
assertion. The marker existed, the rule was compiled,
and it never triggers. Measured over one full-battery boot, 1024 commits:

```
pid0=65  exentos=65  ·  max_delta=4.000  ·  max_elegible=0.199
```

Two independent reasons, and neither is "the detector is broken".

**One · nothing in the battery performs the signature it looks for.** The rule
targets *"mass new bridge edges typical of ransomware renaming N files to N
encrypted twins"*. The fixture wired to it, `stage7_demo`, writes
`/root/.bashrc`, `/etc/crontab`, `backdoor.service` and `backdoor.timer` ·
four files, establishing **persistence**. The demo array calls it
*"destructive ransomware (persistence)"*, contradicting itself inside its own
parentheses. Whoever wired the check read "malware fixture" as "ransomware
signature".

**Two · the threshold became unreachable when the graph grew.** `mean_κ` is an
average over *every* edge. It travels 0 → 20 across a boot and settles to
±0.05 late on, because the graph went from 128 edges to 2048. A fixed 2.0
absolute drop was calibrated when the graph was tiny · the only delta that
large in the whole boot is 4.000, from `sotfs:init`, which is the honeypot
seeding its own bait and is correctly exempt.

That is not a hypothesis. `dpkg-install` extracts a `.deb` · dozens of file
creates from a box that is **not** exempt · and moved the mean by less than
1.0. A mass-file-op burst can no longer produce a 2.0 drop on this graph. And
the exemption is not involved at all: `exentos=65` equals `pid0=65`, so
`sotfs_curvature_exempt()` never fired once.

**First attempt, and it was not enough.** The check declared its precondition as
a fixture that did not exist (`sotos> ransomware-demo`), so it read *not
exercised* instead of *failed*. That was honest · conditioning it on its own
marker would have made a check that can never fail, which is worse than a
permanent red · but it traded a red that could not fire for a grey that could
not either. What actually fixed it is below.

### The fix: stop averaging

The diagnosis above stops one step short. "The threshold became unreachable
when the graph grew" invites the wrong repair · lower the threshold · and that
repair does not work, because the quantity keeps shrinking as the graph keeps
growing. Write the algebra out and the real problem is visible. Deleting a leaf
from a directory of degree `a`, on a tree (no triangles, which is what a
filesystem is), moves the mean by

```
caida = (2a - m - 2) / (E - 1)          m = media previa, E = aristas
```

That is **O(1/E)**. It is not miscalibrated, it is *diluted*: the affected edge's
contribution is averaged over 2047 unaffected ones. To reach 2.0 at E=2048 you
need a directory of roughly a thousand entries. Any threshold you pick dies the
next time the graph grows.

So the rule stopped averaging. The curvature of the edge that was **removed**
comes back exactly from two aggregates the hook can already compute, without
changing its signature and without knowing which inode was touched. If the
removed edge joined vertices of degree `a` and `b`:

```
ΔΣdeg² = (a-1)² - a² + (b-1)² - b² = -2(a + b - 1)
  =>  κ = a + b - tri - 2 = (-ΔΣdeg² / 2) - 1 - tri
```

On a tree the equality is exact; with triangles the recovered value is κ+tri, an
upper bound. And that is where the actual signature appears: **emptying one
directory lowers its degree by one at a time**, so the curvatures of the edges
that leave form a chain `k, k-1, k-2, ...`. Scattered deletes across the tree do
not form that chain. That distinction is precisely what an average over every
edge cannot see, and it is scale-free · it does not care how big the graph got.

**The thresholds are set against a budget, not by eye.** The anomaly engine
scores consecutive unlinks 2, 4, 6, 8, 10, 12, so a box starting from a clean
score crosses T2=40 on its **sixth** delete · and at Tier 2 `backends_sotfs.c`
drops the unlink *before* `sto_local_begin`, so there is no commit and the
curvature hook never runs. The detector has five deletes to decide in. Hence
`SOTFS_DRAIN_RUN_MIN = 3`, with `SOTFS_DRAIN_HUB_MIN = 4` on the first κ of the
run so that `rm` of three files from a three-file directory is not an alert.

**Rule 2 (LATERAL) was retired**, not retuned: κ = dx + dy - tri - 2 with
dx ≥ 1+tri and dy ≥ 1+tri gives κ ≥ tri ≥ 0, so a rule that fires on
κ < -1.0 is demonstrably dead code. Fixed as a host test (`test_curvature.c`
case 8: min κ = 1.0 over 259 edges of 12 graphs built with chords).

**What is verified, and where.** The whole rule runs on the host with plain
`cc`, no seL4 and no QEMU · `just test-curvature-unit`, cases 9 to 12: the
identity the local κ comes from, the drain that fires, and four benign shapes
that must not (deletes scattered across four directories, a small directory
emptied, an exempt pid, and another sotbox committing in between). 25 asserts.

**And the gate can fail again.** The fixture that performs the signature was
already in the tree under another name: `anomaly-test` deletes six files in a
row from `/tmp` (`st_b0..b5`). Four reach the graph before the score engine
promotes it to Tier 2, which is one more than the rule needs.

### What it actually fired on, first boot

Four alerts in one full-battery boot. One was the fixture. **Three were
`dpkg`:**

| κ0 | what | verdict |
|---|---|---|
| 32 | `/tmp/st_b0..b2` · `anomaly-test` | true positive |
| 8 | `/usr/share/doc/hello/*.dpkg-tmp` · temp cleanup | false |
| 7 | `/var/lib/dpkg/updates/0001,0002,...` · journal cleanup | false |
| 12 | a run of renames over existing files | false |

Three false out of four is how a detector dies: the operator learns to skip
the marker. And the threshold cannot fix it · the benign runs went to **7**,
longer than the attack's 3, and their κ0 spanned the attack's range. There is
no cut on `(run, κ0)` that separates these.

That is the finding, and it is more useful than the alert was: **a package
manager emptying a directory of temporaries leaves exactly the same shape as
ransomware emptying a directory of documents.** Topology does not know the
difference and no refinement of the topology will teach it. What separates
them is *provenance*, which a honeypot knows for free.

So `sotfs_curvature_exempt` now also exempts `trusted` boxes. That is a
property, not a name-match: `dpkg` arrives via `install_run`, which spawns
with `trusted=true` · the honeypot running its own tooling, the same category
as `pid == 0`. `lucas_set_tier` already refuses to promote a trusted box, so
the alert there contained nothing to begin with; it was pure noise.

**What that blinds, said out loud:** anyone executing inside a trusted box
drains without an alert. If an attacker is there they have already defeated
the tier machinery entirely, and this rule is not the control that matters.
The drain still reaches the log, tagged `(exento)` · the exemption suppresses
the *alert*, not the *measurement*, and the per-boot instrument now prints the
longest exempt run too. Without that number, "the threshold separates well"
is a belief.

### The fixture, and what it caught on its way in

`ransomware-demo` (`src/test/sotOs-ransom-demo/`) stages `/tmp/docs` with 8
documents and 8 `.enc` twins and then drains the originals. It writes **zero
bytes**, which looks like a strange ransomware fixture and is the load-bearing
decision: a `write()` costs 1 point in the anomaly engine and moves curvature
by exactly zero (writing to a file that already exists moves no edge), and at
score 20 the Tier-1 gate refuses every `open(O_CREAT)` · so a fixture that
wrote its 16 files would die halfway through its own staging while its markers
claimed it finished. Staging is free, so the drain starts at score 0 with the
whole budget.

**First run, measured: `[ransom] originals deleted ok=8 contained=0`.** All
eight deletes landed. Containment never acted, and finding out why was worth
more than the fixture was.

The anomaly engine resets a pid slot's score when a new sotbox takes it. It had
exactly one signal for that: lucas's monotonic `write_count` going *backwards*.
A box that never writes sends `lucas_count = 0` on every event, the `!= 0`
guard skips it, and **the box inherits the previous tenant's score and
`applied_tier`**. The fixture took pid 1 right after `anomaly-test`, which had
left `applied_tier = 2`, so `target > applied_tier` was false on all eight
deletes: no promotion line, no `procd_set_tier`, nothing.

The dangerous direction is the one that was live. Not "a fresh box starts under
suspicion" but **"a fresh box starts marked as already contained, and runs
free."** The engine had it on the books as handled.

The fix needed no new plumbing: `procd_slot` already travels in `MR(4)` and was
already being stored. It is unique per spawn (230 spawns in the measured boot,
slots 1..N with no reuse) · it is the tenant identity the write counter was
trying to approximate. Either signal now resets; the old one stays because it
covers the case where the procd announce failed and the slot is 0.

### What the boot says now

```
[ransom] staged 8 documents + 8 encrypted twins in /tmp/docs
[sotfs-θ] drenaje · pid=1 corrida=2 κ0=16 κ=15 op=sotfs:unlink
[sotfs-θ] drenaje · pid=1 corrida=3 κ0=16 κ=14 op=sotfs:unlink
[sotfs-θ] RANSOMWARE candidate · 3 borrados encadenados · κ0=16 κ=14 pid=1
[anomaly-ext] curvature alert · pid=1 rule=RANSOMWARE severity=16000
[anomaly-ext] OP_SET_TIER slot=46 new_tier=2 rc=0
[tier2-auto] pid=1 escalated via CURVATURE (rule=RANSOMWARE)
[functor]    pid=1 transition F_0 → F_2
[isolated]   pid=1 tier=2 · sotfs unlink /docs/doc_3 silently dropped
[isolated]   pid=1 tier=2 · sotfs unlink /docs/doc_4 silently dropped
[isolated]   pid=1 tier=2 · sotfs unlink /docs/doc_5 silently dropped
[isolated]   pid=1 tier=2 · sotfs unlink /docs/doc_6 silently dropped
[isolated]   pid=1 tier=2 · sotfs unlink /docs/doc_7 silently dropped
[ransom] originals deleted ok=3 contained=5
```

**The curvature rule contained the box three deletes before the counter would
have.** From deletes alone the score after three is 2+4+6 = 12; the counter
needs six deletes to reach T2=40. The topological detector got there at three,
and the `severity=16000` it reported is what pushed the score over. Five of the
eight documents survive that would not have.

That is the case the rule exists for, and it is the mirror image of the one it
cannot serve (`simulated_attacker.py`, below): the counter wins when the box
has already spent score on other things, the curvature rule wins when the box
goes straight for the documents.

Two alerts in the boot, both true, no false ones. Suite: **49 passed, 0 failed,
5 not exercised** (it had been 45 / 1 / 5, with `sotFS-θ·trigger` the failure).

### The bound on the whole approach

Worth stating because it is a theorem, not a limitation of this
implementation. The classic encrypting ransomware renames `doc` → `doc.enc`
in place. On the graph that is: remove edge `(parent, "doc")`, add edge
`(parent, "doc.enc")` · same parent, same child inode. Every degree is
unchanged, `E` is unchanged, ΔΣ`deg²` is zero, and **every** κ in the
graph is identical before and after.

So the encrypting variant is invisible to *any* detector built on FS topology,
by construction · not because this rule is coarse. What has a shape is the
**destructive** variant: deletes, and renames that land on an existing name
(which reduce to the same degree arithmetic as a delete, which is why the
third false positive above was a rename run).

A cross-directory mass-move · exfil staging · is also ΔE = 0 and equally
invisible to this rule, though not to topology in principle: it moves degree
from one hub to another. Nothing measures that today.

### What this still does not catch, stated plainly

`simulated_attacker.py` · the script the README's Scenario A figure is built
from · does **not** fire the new rule either, and the reason is more
interesting than the old bug. Its Stage 4 mass-delete is exactly the right
shape, but by then it has read credentials twice and written six files, so its
score is ~35 before the first delete. Two deletes take it to 41: Tier 2, and
the third delete is dropped before it can reach the graph. The run stops at 2.

**Two detectors race, and the cheaper one wins by cutting off the other's
input.** That is not a defect to paper over · where the score engine is already
confident, a second alert adds nothing. The curvature rule earns its place in
the opposite case: a box that goes straight for the documents without first
tripping anything the counter weighs. Whether real attacker traffic looks like
that is an open question this tree cannot answer by itself.

The corollary is a constraint on any future rule here: **no rule that needs
more than five graph-touching destructive ops can ever fire**, because the
containment engine will have silenced its own subject first. Any proposal in
this area has to state its budget before its threshold.

**Instrument, kept and rewritten.** `graph_curvature.c` still prints the rule's
headroom once per boot, now measuring the rule that exists:

```
[sotfs-θ] margen · 1024 commits, 65 exentos · corrida de drenaje mas larga
          no exenta = N (κ0=K pid=P) · umbral corrida>=3 κ0>=4
[sotfs-θ] margen · regla retirada (caida de la MEDIA): mayor caida no exenta
          = 0.199 contra umbral 2.000 · por eso se retiro
```

The second line is the retired rule's epitaph: it keeps measuring what it would
have needed, so the claim "it could not fire" stays checkable rather than
becoming folklore.

### Newly visible: replay drops a third of its records

Compaction (§10g) had a second-order effect nobody was looking for. With the
WAL permanently full, `simreboot` failed at phase 1 with `rc=-28` and there
was nothing to replay. It succeeds now · ten cascades per boot, all `rc=0` ·
and that means WAL replay is genuinely exercised for the first time in a
long while. It reports:

```
[wal] replay applied 754 records · torn 0 · failed 325
```

**A large fraction of the records does not apply.** The first reading of this
said *"thirty per cent, on every replay, consistently"* · that was one sample
stated as a rate. Across four boots of the gate the count is nowhere near
steady:

| boot | applied | failed |
|---|---|---|
| 1 | ~750 | 325 / 319 |
| 2 | ~750 | 446 / 387 |
| 3 | ~750 | 50 / 44 |
| 4 | 830 | 236 / 217 |

(Two figures per boot because there are eleven replays and the last two are
quoted.) So it ranges from ~5% to ~55% and tracks what the battery happened to
write, which is itself a clue: the failures land on files the demo rewrites
repeatedly · `/gitrepo/.git/config`, `/hello-libc.elf`, `hello.mo`,
`hello.mo.dpkg-new`, `/var/lib/dpkg/status`, `/usr/.uprobe`. Sampled, they are
`kind=0x8` (BLKMAP) with `rc=-28`.

A caution about the numbers, because the first reading was wrong: the log
shows **44** `apply FAILED` lines, and that is 4 per replay times eleven
replays · the per-record print is deliberately capped. 44 is a count of
*lines*; 325 is the count of *failures*, and only the summary carries it.

One contributor is already fixed and was mine: `SOTFS_ERR_EXISTS` from a
re-applied `MKDIR`/`CREATE_FILE` was being counted as a failure. Replaying the
creation of something that is already there is the log agreeing with reality ·
the same argument `KIND_UNLINKP` already makes for the symmetric case. That
removed `usr`, `var` and `installed` from the printed list and left the bulk
untouched.

**The cause, measured.** `rc=-28` had **five** paths out of `sotfs_attach_block`,
not three, and the single caller collapsed them all with the comment
*"ENOSPC · out of mapping slots"*. Each path now reports its reason, and the
replay summary breaks them down when any fire:

```
[wal] attach fallidos por razon · badarg=0 alias-repoint=4 alias-new=161
                                 sin-ranura=0 blk_mark=0
```

**`sin-ranura` is zero.** The comment was not merely imprecise, it was wrong
about every single failure. 97% are `alias-new`: a *new* mapping wanting a disk
block another mapping already names, i.e. the never-alias guard refusing.

So the next question was which two files fight, and naming the pair · the move
that cracked the aliasing in §10g · answers it:

```
alias-new · blk=35 lo pide /usr/.uprobe             (fid=450) y ya es de fid=28
alias-new · blk=39 lo pide /var/probe               (fid=451) y ya es de fid=414
alias-new · blk=64 lo pide /gitrepo/.git/config.lock (fid=453) y ya es de fid=63
```

**The requester is always a freshly allocated inode (450-453, consecutive); the
owner is always an established low one (28, 58, 63, 241, 414).** That is not a
deletion the log failed to record · it is `BLKMAP`'s *self-sufficient* branch
firing: `sotfs_resolve_path(rec->name)` does not find the file, so the case
creates one (§10c added that deliberately, so a block map would not depend on a
`create_file` record having landed first), and the brand-new inode then fights
the real owner for the block.

**Naming the owner's path settles it, and it is neither shape I predicted.**

```
pide /usr/.uprobe               ya es de fid=28  en /usr/lib/apk/db/installed
pide /var/probe                 ya es de fid=414 en /fontconfig/CACHEDIR.TAG
pide /probe                     ya es de fid=241 en /var/lib/dpkg/info/hello.md5sums
pide /gitrepo/.git/config.lock  ya es de fid=63  en /gitrepo/.git/HEAD
```

The owners are **unrelated files, all reachable at valid paths**. So it is not a
resolution bug, not a rename of the same file, and not an orphan. The disk block
was freed by one file and legitimately reallocated to another · and the stale
`BLKMAP` record then resurrects its old owner (via the self-sufficient branch,
hence the fresh inode) and loses the fight for the block.

Which means the guard is doing exactly its job: **the log has holes where a
block was freed without a record.** Confirmed by counting: `/usr/.uprobe` is
journalled once, `/var/probe` once, `/probe` five times, `config.lock` eight ·
and **not one of them has an unlink record**.

Two distinct sources found so far, which is why they were worth separating:

**A · the rename IS journalled, with a numeric parent.**
`kind=rename 54:config.lock -> 54:config`. That is `KIND_RENAME`, one of the
five kinds this section already lists as replay-unsafe because *"they replay
correctly today because their live call sites are root-parented"* · and here
the parent is **54, not the root**. Inode ids are not stable across replay
(§10c), so the record removes the lock from whatever inode 54 means on the
replayed graph. The documented hazard, caught firing.

**B · the probe files.** `/probe` and `/var/probe` come from a mount-namespace
selftest that deliberately writes `"/probe"` through two different mount roots
to prove they land on distinct inodes. Their blocks end up owned by dpkg and
fontconfig files, so the blocks *were* freed · with no unlink record. The exact
free path is not yet identified and is the next measurement.

**What this does not settle:** whether the remaining ~150 per replay are all A
and B or whether there are more sources. The refusal line names the pair now, so
the way to find out is to widen the sample rather than to reason about it.

**Cerrado, y no como decia aca.** Este parrafo pedia "un umbral relativo a la
media actual" y eso tampoco hubiera funcionado: la caida es O(1/E) sea cual sea
la escala contra la que se la mida, asi que ningun umbral sobre la MEDIA
sobrevive al crecimiento del grafo. El arreglo fue dejar de promediar · ver
*The fix: stop averaging* mas arriba. Y sobre Rule 2, "no se midio aca" era
generoso: κ ≥ tri ≥ 0 la hacia inalcanzable por construccion, o sea codigo
muerto demostrable, no una regla sin medir. Se retiro.

## 9k — Los gates sin receta: el numero estaba mal y la podredumbre no estaba donde se esperaba

**Barrido del 2026-08-27.** La deuda estaba anotada como "53 de 96 gates no
tienen receta en el justfile". Recontado con `just gate-reachability`, que
calcula alcanzabilidad **transitiva** en vez de buscar el nombre en el justfile:

```
94 gates · 43 directos, 16 indirectos, 35 huerfanos
```

Los 16 indirectos no son deuda: un runner que si tiene receta los invoca
(`scripts/labyrinth-validate.sh` corre cinco, `scripts/v1.0-rc1-validate.sh`
otros seis). Contarlos como huerfanos inflaba la deuda; contar "sale el nombre
en el justfile" tambien la subestima al revez, porque un gate nombrado en un
comentario no se ejecuta nunca. Por eso el conteo ahora es una receta y no un
numero escrito a mano.

**Lo que se busco y NO estaba.** La hipotesis era que los gates huerfanos
habrian envejecido contra el producto, como paso con `tools/captures/`, donde
cuatro marcadores retirados (`sentinel-ext`, `ghost]`, `phantom`, `HONEY_READ`)
hacian que la captura saliera vacia y pareciera terminada. Se escribieron dos
chequeos para eso:

| chequeo | alcance | resultado |
| --- | --- | --- |
| `just test-gate-markers` | todo `[tag]` que un gate grepea existe en `src/` | **0 de 94** |
| referencias a archivos | toda ruta que un gate invoca existe | **0 de 94** |

Los cuatro marcadores que el linter marco al principio los emiten sondas bajo
`tools/` (`blk-cache-probe.py`, `leak_probe.c`, `mcap_probe.c`, `vdso_probe.c`),
no `src/`; estan en su ALLOW con la razon. **La higiene de renames en los gates
esta limpia.** Es un resultado negativo y vale escribirlo: la podredumbre de
nombres era especifica de los scripts de captura, no general del arnes.

**Lo que si estaba: gates que acusan al producto por una precondicion ausente.**
Tres, todos con la misma forma y todos verdes cuando la precondicion se cumple:

| gate | falta | lo que imprimia |
| --- | --- | --- |
| `ssh-auth-gate.sh` | `sshpass` en el host | `FAIL curve25519-sha256 not negotiated` |
| `ssh-kex-gate.sh` | nada booteado en `:18022` | `FAIL no host key — KEX did not complete (incorrect signature / H mismatch?)` |
| `real-vfs-gate.sh` | el log que grepea | cinco `FAIL`, uno por marcador |

`real-vfs-gate.sh` ademas decia en su cabecera *"boots, runs `real-vfs`"* y no
bootea nada: solo grepea. Con el log ausente, `grep` mandaba el error a stderr
"que nadie mira" y los cinco asserts daban FAIL con forma de defecto de VFS.

La causa comun es que un gate mezclaba dos preguntas en un solo codigo de
salida. `tools/gate-preflight.sh` las separa: **1 = el producto se porto mal**,
**2 = no pude evaluar el producto**. Sin esa distincion un rojo no significa
nada hasta que alguien lea el script; con ella, un 2 nunca miente.

Verificados contra un arranque vivo: `ssh-kex` PASS, `ssh-auth` PASS (los dos en
el mismo boot), `vdso-elf` PASS 10/0 host-only.

**Lo que queda, dicho como esta.** Los 35 huerfanos restantes **no se
ejecutaron**. Se clasificaron por precondicion, no por resultado:

- **17 necesitan red del invitado** (apk/apt/egress/pip) — son los mas caros y
  los que mas probablemente hayan envejecido.
- **16 necesitan solo un arranque** (wal-tear, wal-torn, wal-blob-truncate,
  protnone, procfs-live, pid-unify, vdso, vdso-deception, hassh, heap-leak,
  fastpath, python-repl, shell-output-hole, sotctl-native, ssh-disconnect,
  tools-fs).
- **2 necesitan staging de Wine** (`wine-crt`, `wine-prefix-persist`).

### Los 16 que solo necesitaban un arranque: corridos

Se corrieron los 16. Ahora tienen receta porque se ejecutaron, no antes.

| gate | veredicto |
| --- | --- |
| `protnone` | PASS |
| `pid-unify` | PASS |
| `vdso` | PASS |
| `vdso-deception` | PASS |
| `hassh` | PASS · HASSHServer `e42184b06d45385a906f0803d04c83da` == OpenSSH 9.7 |
| `tools-fs` | PASS |
| `ssh-disconnect` | PASS |
| `python-repl` | PASS |
| `shell-output-hole` | PASS |
| `procfs-live` | FAIL — **bug del gate** — arreglado — PASS |
| `fastpath` | **FAIL** · el unico rojo de producto |
| `sotctl-native` | FAIL — premisa del gate falsa — arreglado — SKIP (2) |
| `wal-tear` | INCONCLUSIVE · necesita build instrumentado |
| `heap-leak` | INCONCLUSIVE · arranque 1 sin apagado limpio |
| `wal-blob-truncate` | INCONCLUSIVE · ningun record `len=2567` |
| `wal-torn` | 2 de 4 cortes verdes · necesita mas de 560 s |

**El unico rojo de producto: `fastpath`.** `sched_yield` mide **15898 / 15824 /
16230** ciclos en tres corridas — dispersion de 1.3%, o sea senal, no ruido —
contra un umbral de 12000. El umbral esta bien fundado: el piso *con* fast-path
es ~9000 y *sin* el ~17000 (`tools/eval/t5-syscall/RESULTS.md`), y lo medido cae
pegado al segundo. El atajo depende de `st->n_threads == 0` en
`lucas_sys_sched_yield` (`handlers_proc.c:381`); **no se determino** si el probe
tiene hilos o si lo que no se toma es el atajo de registros de
`lucas_handle_one_fault`. Queda ahi, localizado y sin diagnosticar.

**`procfs-live` premiaba ser detectable.** Fallaba en
`readlink /proc/self/fd/999`, exigiendo ver `No such file`. Pero `readlink` es
**silencioso por diseno**: imprime el target o nada, y los diagnosticos salen
solo con `-v`. Medido en los dos lados:

```
GNU coreutils          readlink /proc/self/fd/999      salida=[]  rc=1
busybox del invitado   readlink /proc/self/fd/999      salida=[]  rc=1
busybox del invitado   readlink -v /proc/self/fd/999   "cannot read link: No
                                                        such file or directory"  rc=1
```

(el busybox se midio corriendo `src/test/lucas_busybox/busybox-static.bin`, el
binario exacto del invitado, sobre el Linux del host). O sea que el assert era
inalcanzable para cualquier implementacion correcta, y si sotOs hubiera impreso
ese texto sin `-v` habria sido un **tell**. Se agrego el `-v` a la sonda; el
gate pasa.

**`sotctl-native`: la premisa del gate era falsa. Arreglado.**

Su cabecera decia *"the sotShell scripted demo runs `sotctl sessions`, which
execve-launches the native sotctl seL4 binary"*. No lo hace. `sotctl sessions`
en el prompt `sotos>` es un builtin de sotshell que manda
`seL4_Call(orch_ep, ORCH_OP_SOTCTL)` (`sotshell/main.c:3999`); la ruta execve es
otra, se dispara cuando un invitado **ejecuta** `/usr/bin/sotctl`
(`orch/execve.c:870`).

El binario nativo solo lo lanza `orch_spawn_sotctl_pool()`, y a esa funcion se
llega por exactamente dos caminos (`orch/fault_loop.c:180` y `:198`):

- `g_sotctl_request`, que pone la ruta execve, o
- el poll de `shell_ep`, que exige `g_orch_shell_ep != 0 && g_ssh_shell_active`
  (o sea, con un atacante SSH vivo).

El demo headless no toma ninguno. Y `orch/main.c:4226` documenta que el spawn
nativo **de arranque se removio a proposito** — rompia la coreografia de IPC del
boot y el demo headless quedaba mudo — cerrando con *"Do NOT re-add a boot-time
native spawn before the sotShell window"*. El gate seguia asertando justo eso.
Encima bootea con `</dev/null`: no puede tipear, asi que no puede manejar
ninguno de los dos caminos que si lanzan el binario. **Sus cuatro asserts eran
inalcanzables por construccion**, no solo el del marcador inexistente.

Ahora assertea lo que ese arranque SI prueba (sotshell pide el CLI nativo por la
via formal; libsot renderiza la tabla sobre truth-core; ningun fault atribuido a
sotctl) y **saltea** las patas del binario nativo con salida 2, nombrando los dos
caminos que las ejercerian. Verificado: `RC=2`.

*Y una leccion de anclaje.* La linea `spawning the NATIVE sotctl` **estaba** en
el serial, pero mi primera extraccion — anclada en `[sotshell] ` — no la
encontraba: el empalme del serial le habia pegado el prefijo a otra linea. Casi
concluyo que la via formal tampoco corria. Los greps del gate ahora anclan en la
parte del medio, sin el `[tag]`, que es la que sobrevive al empalme.

*Sobre el linter.* `tests/host/repository/test_gate_markers.py` no agarro esto porque chequea
tags `[foo]` y `[sotctl]` si existe — la **frase** `native spawn rc=0` es lo que
no. Limitacion conocida: el linter valida marcadores, no frases.

**Los tres INCONCLUSIVE estan bien hechos** y vale decirlo: ninguno se llama
FAIL. Cada uno nombra la precondicion que falto, y `heap-leak` documenta ademas
que su *primera* version leia `used=0` tres veces y daba PASS sin medir nada.

**Una advertencia de metodo.** Las primeras corridas de `protnone` y `wal-torn`
dieron INCONCLUSIVE, y era **artefacto de mis propios kills**: la tanda de fondo
se corto por limite de tiempo y mato el QEMU de los gates a mitad de camino.
Corridos limpios, `protnone` da PASS y `wal-torn` verde en los cortes que
alcanza. Un INCONCLUSIVE hay que reproducirlo antes de anotarlo, igual que un
FAIL.

## 9m — La tanda de red: 8 de los 17 no necesitaban red

**Primera correccion: mi clasificacion estaba mal.** Los agrupe con un regex que
matcheaba `apk `, `dns`, `curl`. Reclasificados por el host externo que contacta
cada uno, de los 17 solo **9 necesitan internet** (`apk-net-install`,
`apk-net-update`, `egress-http`, `egress-install`, `egress-pip`,
`egress-pipbuild`, `egress-pipdeps`, `egress-python`, `py-e2e`). Los otros **8
son corribles ya**, y se corrieron.

| gate | veredicto |
| --- | --- |
| `http-date` | PASS |
| `persona-coherence` | PASS |
| `apk-union` | PASS |
| `apk-upper-so` | PASS |
| `pool-reentry` | FAIL — **bug del gate** — reescrito — PASS |
| `apt-install` | **PASS falso** — arreglado — SKIP (2) |
| `vhost-speed` | SKIP (2) · falta el tap, ya lo decia bien |
| `shell-trusted` | FAIL — causa arreglada — sigue FAIL por otra, ver §9n |

### `pool-reentry` auditaba cinco nombres, no la operacion

Buscaba `s_term_doom_st`, `s_py_st`, `s_apt_st`, `s_apk_st`, `s_hx_st` — cinco
estaticos con una copia de la guarda cada uno — y reportaba **nueve fallas**,
tres etiquetadas *"(regression)"*. No hubo ninguna regresion: las cinco copias se
reemplazaron por `orch_demo_acquire()` (ahora en `src/orch/launch_pool.c`), que implementa la
guarda **una vez** sobre `g_demo_box[]` con dueño por slot. Las tres cosas que el
gate queria — el test de `seL4_objects_owned`, el centinela con el tag del pool,
la salida temprana — estan las tres.

Y el gate viejo fallaba en la otra direccion tambien: reescrito para asertar la
operacion, reporta que **19 pools** pasan por la guarda comun. Enumeraba cinco.
Los catorce restantes nunca los habia mirado, y un sexto pool nuevo habria
quedado cubierto de palabra.

Actualización R7, 2026-09-06: el gate público ejecuta ahora el pool productivo
y el despacho anidado bajo ASan/UBSan. Ya no depende de greps en main. Conserva
separado el doble lanzamiento cronometrado dentro de una VM; ver
[evidencia de la extracción](evidence/refactor-orch-demos-2026-09-06.md).

### `apt-install` imprimia un PASS incondicional

```sh
for i in 1 2; do apt-get update && break; echo UPDATE_RETRY_$i; sleep 5; done; echo UPDATE_RC=$?
```

`$?` despues de `done` es el estado del **ultimo comando del cuerpo**. Si
`apt-get update` falla las dos veces, el ultimo es `sleep 5`, que sale 0, y se
imprime `UPDATE_RC=0`. **`UPDATE_RC` no podia ser distinto de cero nunca.**
Medido: con `apt-get: not found` en el invitado, el gate igual imprimia
`PASS · apt-get update RC=0` y recien fallaba mas abajo en el dpkg. Un verde
falso es peor que un rojo falso: el rojo se investiga, el verde se cita.
Arreglado, y ademas ahora saltea con 2 cuando falta la persona Debian.

### `shell-trusted`: el rojo real

Siete patas funcionales pasan, incluido **`pip install six` real por el cable**
(o sea que la salida del invitado a pypi anda). Lo que falla es el conteo de
faults, y es **deterministico** — dos corridas, conteos y direccion identicos:

```
5  VMFault (slot=2) · faultIP=0x11f3858 addr=0x11f3858 ifetch=1 fsr=0x14
2  code=139 · reaping
1  code=139 (immediate)
```

El fault cae justo despues de `[fork] child resumed (slot=2 pid=3)`, con la
region MMAP de 79608 paginas recien copiada (CPython corriendo pip).

**No es el bug de fork-child ya arreglado.** `docs/v1.0-known-limitations.md:175`
documenta uno de forma parecida (8 faults, `code=139`) pero con firma distinta:
aquel fallaba en el **entry del ELF** con **todos los registros en cero**; este es
en medio de la ejecucion con registros vivos (`rsp`, `rbp`, `rdi`, `rsi`, `rdx`
poblados). El numero 8 coincide por casualidad: el grep cuenta una union.

Sin diagnosticar. Nadie lo habia visto porque el gate no tenia runner — es el
argumento entero de esta seccion, encontrado por accidente.

Quedan **11 huerfanos**: 9 que necesitan internet del invitado y 2 de staging de
Wine. No se ejecutaron.

## 9l — fastpath: las dos causas que el gate nombraba son falsas

`just gate-fastpath` falla de verdad y de forma reproducible. Lo que decia sobre
POR QUE fallaba no se sostiene.

**El sintoma.** `sched_yield` cuesta muy por encima del presupuesto de 12000
ciclos. Ocho corridas, minimo sobre 10000 iteraciones cada una:

```
15898  15824  16230  15522  14116  14370  17628  18186
```

El veredicto FAIL es estable en todas. El numero se mueve ~13% entre corridas
(13.7k a 19.3k contando las de bisección), asi que las tres primeras "1.3% de
dispersion" eran tres corridas seguidas, no la variacion real.

**El mensaje del gate ofrecia dos causas y no podia elegir:** *"fast-path not
active or seL4_Yield not skipped"*. Las dos estan medidas como falsas.

*Primera: no es el `seL4_Yield()`.* Se agrego un CONTROL al probe. `getpid`
(sysno 39) esta en el mismo conjunto `lucas_is_trivial_syscall()`, toma el mismo
atajo con las mismas condiciones, y lo unico que NO hace es el `seL4_Yield()`
que `lucas_sys_sched_yield` emite cuando `n_threads != 0`. Cronometrar los dos
en el mismo arranque separa las dos explicaciones. Resultado:

```
sched_yield_cycles=15522  getpid_cycles=15826
sched_yield_cycles=18186  getpid_cycles=19328
```

Van juntos. `getpid` no llama a `seL4_Yield` nunca y cuesta lo mismo.

*Segunda: el atajo SI se toma.* Con `-DLUCAS_FASTPATH_DIAG` (apagado por
defecto, `src/lucas/fault_loop.c`), en el `faultip` del probe:

```
[fastpath-diag] sysno=24 n_threads=0 n_pending=0 faultip=0x400275
                is_dynamic=0 fp_in_text=1 TAKEN=1
```

`0x400275` es el probe: `fastpath_probe.bin` carga en `0x400000` con entry
`0x400240`. Las cuatro condiciones se cumplen y el atajo se ejecuta.

**Y no es el dispatch.** Bisecado con el toggle `T5_ELIDE_DISPATCH` que ya
existia en el arbol, o sea con `lucas_dispatch_call` elidido por completo:

```
sched_yield_cycles=18910  getpid_cycles=18860
```

Sin mejora. El dispatch no aporta nada al costo.

**Lo que queda, sin determinar.** Adentro del atajo sobreviven el round-trip del
fault de seL4, `WriteRegisters`, el `Reply`, y el `trace_emit_enter` que corre
antes que todo (`fault_loop.c`). Ese emit es memoria pura -- `memset` + fold de
cadena + copia de 96 bytes + store atomico, sin IPC -- asi que el comentario de
`fault_loop.c:219` que habla de *"FS IPC that clobbers the IPC MRs"* describe
algo que `ring_publish` hoy no hace.

**El piso re-medido aca, y por que el umbral no aplica.** Se re-midio. Cuatro
arranques, maquina quieta (`load < 0.30` al arrancar cada uno, verificado), sin
pinneo:

```
sched_yield   13470   16834   19890   14808
getpid        14478   16792   19994   14086
```

Minimo de minimos: **13470**. La referencia es `RESULTS.md:100`, *"official
baremetal run 20260628T132259Z reported baseline min=**8706** (more
isolation)"*. O sea ~1.55× el piso documentado.

**La causa es estructural, no una regresion.** Este anfitrion corre KVM
*adentro* de WSL2/Hyper-V: `systemd-detect-virt` devuelve `wsl` y el flag
`hypervisor` esta puesto en `/proc/cpuinfo`. Es **virtualizacion anidada**. Y
`RESULTS.md:113` dice que *"the seL4 fault round-trip is the irreducible ~99%
floor"* — ese round-trip es exactamente lo que un VM exit anidado encarece.
El 8706 salio de un *"official bare-metal run, full isolation protocol"*
(`RESULTS.md:29`) sobre otra CPU; el de aca es un Core Ultra 7 155H bajo WSL2.
El umbral de 12000 codifica un piso de bare metal y **no se puede alcanzar en un
anfitrion anidado por construccion**.

La dispersion lo confirma: aun con la maquina quieta el numero va de 13470 a
19890, 47% de rango. Un bare metal con protocolo de aislamiento no se mueve asi.

Se probo tambien pinneando a los cores 2,3 como hizo `RESULTS.md`: **empeora**
(22102, 18738, y 29526 con carga). Con 16 cores y un QEMU que necesita mas de
dos, el pinneo genera contencion en vez de aislamiento. La receta del doc no se
traslada a esta maquina tal cual.

**Que hace el gate ahora.** Si el anfitrion esta virtualizado, sale **2** (no
evaluable) en vez de **1** (el producto fallo), imprime el numero igual como
referencia relativa entre corridas en la misma maquina, y dice que para juzgarlo
hace falta bare metal con el protocolo de aislamiento. El 12000 sigue siendo el
umbral correcto — para el anfitrion para el que se escribio.

**Una correccion que me corresponde.** La biseccion con `T5_ELIDE_DISPATCH` que
hice mas arriba **ya estaba medida en el arbol**: `RESULTS.md:107` registra
`lucas_dispatch_call | baseline - elide_dispatch | -38 | ~0% (within noise)`
desde el 2026-06-28, y `RESULTS.md:113` ya concluia que el round-trip del fault
es el ~99%. Re-derive con dos arranques algo que estaba escrito, por no haber
leido el documento del baseline antes de empezar a medir. La parte que si era
nueva es que las dos causas del mensaje del gate son falsas, y el control de
`getpid`.

**Herramientas que quedan.** El control `getpid_cycles` es permanente en el
probe. `KEEP_SERIAL=1` conserva el serial del gate: antes lo borraba tambien
cuando fallaba, o sea que el rojo llegaba sin nada para mirar y la unica forma
de diagnosticarlo era editar el gate -- que es exactamente lo que costo esto.

## 9n — shell-trusted: el fork propaga 4 MiB de imagen y CPython no entra

Diagnosticado. Es un defecto de producto, deterministico, y esta acotado a una
linea de codigo.

**El sintoma.** `just gate-shell-trusted` pasa sus siete patas funcionales
— incluido un `pip install six` real por el cable — y falla el conteo de
faults, identico en dos corridas:

```
5  VMFault (slot=2) · faultIP=0x11f3858 addr=0x11f3858 ifetch=1 fsr=0x14
2  code=139 · reaping
1  code=139 (immediate)
```

**Los registros dicen donde estaba.** En el fault: `rcx == rip == 0x11f3858` y
`r11 = 0x202`. Esa es la convencion de retorno de `syscall` en x86-64: el
procesador deja el RIP de retorno en `rcx` y RFLAGS en `r11`. O sea que el hijo
**esta volviendo de una syscall** — la del fork — y falla al buscar la
instruccion siguiente. No es un dato corrupto: es codigo que no esta.

**La direccion no cae en ninguna region que el fork propaga.** El mapa que el
propio fork imprime para esa llamada:

```
region TEXT+RODATA: 0x400000..0x600000     512 pages shared (RO)
region DATA:        0x600000..0x800000     512 pages copied
region BRK:         0xc05d000..0xc072000    21 pages copied
region STACK:       0x100f0000..0x10101000  17 pages copied
region LIVE-STACK:  0x1007f000..0x101ff000 384 pages copied
region MMAP:        0x40000000..0x5399f000  80287 pages copied
```

`0x11f3858` (~17,9 MiB) cae en el hueco entre el fin de DATA (`0x800000`, 8 MiB)
y el inicio de BRK (`0xc05d000`, ~201 MiB). **En el hijo esa pagina no existe.**
En el padre si: `slot=1` nunca falla ahi — ejecuta esa direccion sin problema.
El hijo falla 7 veces en ella hasta agotar el tope de faults y morir con 139.

**La causa, en dos lineas.** `src/orch/fork.c:622` y `:645`:

```c
share_region_ro(parent, child, 0x400000, 0x200000, "TEXT+RODATA");
copy_region   (parent, child, 0x600000, 0x200000, "DATA");
```

Dos ventanas **hardcodeadas de 2 MiB**. El comentario de arriba dice *"first
PT_LOAD, **typically** 0x400000 .. ~0x600000"* — y ese "typically" es la
suposicion que rompe. El fork propaga los primeros **4 MiB** de la imagen y
nada mas. Cualquier binario estatico cuya imagen pase de `0x800000` deja al hijo
sin su parte de arriba. El padre aca es CPython estatico corriendo
`pip install requests scapy`; su imagen llega por lo menos a ~18 MiB, que es
donde estaba ejecutando.

**El arbol ya sabia que el hardcodeo era fragil, para otro caso.**
`src/orch/fork.c:693` abre con *"WINE-M1 · dynamic-PIE image regions. The
hardcoded 0x400000/0x600000 ..."* y para PIE dinamico usa `parent->bin_base` con
una ventana de `0x800000`. El caso **estatico grande** no tiene equivalente.

**No es el bug de fork-child ya arreglado.**
`docs/v1.0-known-limitations.md:175` documenta uno de forma parecida (8 faults,
`code=139`), pero con firma distinta: aquel fallaba en el **entry del ELF** con
**todos los registros en cero**, por un arena-revoke del padre que le sacaba el
texto compartido al hijo. Este falla **en medio de la ejecucion, con registros
vivos**, y la pagina nunca estuvo. El numero 8 coincide por casualidad: el grep
del gate cuenta una union de patrones.

### Arreglado

Tres cambios, con vuelta atras automatica para todo binario que ya entraba:

1. **`lucas_state_t.image_end`** (`src/lucas/state.h`) — fin alineado a pagina
   del PT_LOAD mas alto. `0` = desconocido.
2. **`lucas_elf_load_into_client()`** (`src/lucas/elf_segments.c`) lo calcula
   recorriendo los PT_LOAD. Es el unico lugar que los ve para el estatico, y
   cubre los dos caminos que lo cargan: el spawn inicial (`lucas_l1.c`) y el
   execve (`orch/execve.c`).
3. **`fork.c`** copia `0x600000 .. image_end` en vez de `0x600000 + 0x200000`.
   Si `image_end` es 0 o no supera `0x800000`, queda el tramo viejo: **ningun
   binario que entraba en 4 MiB cambia de comportamiento**.

Se copia (no se comparte RO) porque las copias mapean RW pero siguen siendo
ejecutables — este build usa las VMAttributes sin NX — que es exactamente lo
que ya hacia el camino `DYN-BIN` con su tramo de 8 MiB. Y `copy_region` saltea
las paginas no mapeadas, asi que pasarse de largo es barato.

**Medido.** El cargador ahora reporta la imagen real:

```
image_end=0x1b5d000 (23924 KiB)   <- CPython
image_end=0x714000  (3152 KiB)    <- el chico
```

Y el fork la propaga entera:

```
antes:   region DATA: 0x600000..0x800000    ·   512 pages copied
despues: region DATA: 0x600000..0x1b5d000   ·  5469 pages copied
```

**El fault de `0x11f3858 ifetch=1` desaparecio.**

**Sin regresiones**, y se verifico en serio porque `fork.c` es el archivo de mas
radio del arbol:

| verificacion | resultado |
| --- | --- |
| `just smoke` (suite completa) | **56 passed, 0 failed, 0 not exercised** |
| `python-repl`, `tools-fs`, `apk-union` | PASS, 0 faults |

El 56/0/0 es identico al baseline previo al cambio. Importa que los tres numeros
coincidan y no solo el codigo de salida: un check que pasa a **no ejercitado** no
mueve el RC, y esa categoria gris es la que ya habia llevado esta suite de
45/1/5 a 56/0/0 en su momento.

### Y aparecio otro, distinto, que estaba tapado

El gate **sigue en FAIL**, y hay que decirlo asi: no lo dejo verde. Con el hijo
sobreviviendo al retorno del fork, llega mas lejos y choca con otra cosa:

```
4  VMFault (slot=3) · faultIP=0x4038b1 addr=0x0 ifetch=0 fsr=0x6
4  VMFault (slot=2) · faultIP=0x4038b1 addr=0x0 ifetch=0 fsr=0x6
2  code=139 · reaping
1  code=139 (immediate)
```

Es **otra falla**: `addr=0x0` con `ifetch=0` y `fsr=0x6` es una **escritura a
puntero nulo**, no una pagina faltante. `0x4038b1` cae dentro de la ventana de
TEXT compartida (`0x400000..0x600000`), y los **dos** slots fallan en la misma
direccion — o sea un binario comun. Slot 3 corre `lsb_release -a`; slot 2, pip.

No estaba antes porque el hijo moria primero. Es la misma forma que el
precedente que documenta `v1.0-known-limitations.md`: *"the v0.98 flood-fix is
correct — it unmasked a latent bug, did not create it"*. **No diagnosticado.**
El conteo de faults subio de 8 a 11 y eso es real; lo que cambio es que ahora
son de una causa distinta y el trabajo funcional (incluido `pip install six`
por el cable) llega mas lejos.

**Como aparecio.** `shell-trusted` era uno de los gates huerfanos: existia, no
tenia receta, nadie lo corria. El defecto estaba ahi desde antes y el arnes lo
veia — solo que nadie miraba. Es el argumento del barrido §9k en un caso
concreto.

## 9o — La flakiness del shell sobre SSH: la respuesta se calcula y no llega al cable

**El sintoma**, medido dos veces por caminos independientes y una tercera de
frente: `tools/ssh-shell-gate.sh` 9 de 10; `tools/demo-ssh.sh` 5 de 6; y una
tanda dedicada de 10 corridas, **8 PASS / 2 FAIL**.

La firma es limpia y no admite confusion:

| | PASS | FAIL |
| --- | --- | --- |
| lineas del cliente | 38 | **2** |
| lo que ve el atacante | prompt + salida de 5 comandos | `Connection closed by 127.0.0.1` |
| `ssh-shell START` en el serial | si | **nunca** |

**Donde muere, exactamente.** Despues del auth, net-synth **calcula** la
respuesta — el serial dice `inbound SSH · conn=1 req=148 resp=36 bytes` — y
orch tiene que relayarla al TCP. Contando los relays:

```
                    inbound reply (total)   despues del auth
   PASS                   127                    123
   FAIL-2                   4                      0
   FAIL-10                  2                      -
```

**Cero.** No es una degradacion, es una parada completa: el `USERAUTH_SUCCESS`
existe y nunca llega al cable. El cliente espera, el servidor no vuelve a
hablar, y la sesion muere sin prompt.

**No es lentitud.** De `N2 inbound LISTEN` al `auth ACCEPT`: **7.0G ciclos** en
la corrida sana contra **8.8G** en la que falla. Un 26%, no un orden de
magnitud.

### Tres hipotesis que parecian buenas y NO son

Vale escribirlas: las tres explicaban el sintoma y las tres se caen con el dato
al lado. Sin medirlas, cualquiera de las tres habria quedado como "la causa".

| hipotesis | por que se cae |
| --- | --- |
| el trabajo de FS/WAL ahoga la red | los conteos son casi iguales: `wal` 55 vs 50, `graph-curvature` 39 vs 39. Parecian distintos solo porque la corrida sana tiene ~1800 lineas de red diluyendo el resto |
| la bateria de demos del arranque compite | la corrida **sana** autentico *durante* la bateria y funciono; una que falla autentico *despues* de `demo done`. El orden no discrimina |
| `orch shell-loop captive` | aparece **3 veces en las tres** corridas, en la misma linea temprana (~272-285) |

### Lo que si correlaciona, con la muestra que hay

Las **dos** corridas que fallan terminan con

```
[tcp-timer] conn=3 idle 30001 ticks (no progress) · stuck/abandoned · RST + free
```

y la sana no lo tiene: cierra limpio con la secuencia FIN/LAST_ACK sobre
`cid=1`. Es 2 de 2 contra 0 de 1, o sea **una muestra chica**: alcanza para
sospechar, no para afirmar. La sesion SSH es `conn=1` y el reaper toca `conn=3`,
asi que si hay relacion es indirecta.

### El unico lugar del codigo donde una respuesta se pierde sin rastro

`src/orch/main.c:3451`:

```c
struct tcp_conn *c = tcp_conn_by_id(fh.conn_id);
if (!c) continue;                            /* conn closed · drop reply */
```

Un `continue` pelado. Si la conn ya no existe, la respuesta — ya calculada — se
descarta **sin imprimir nada**, y no queda forma de distinguir "paso por aca" de
"orch nunca miro la cola". Se le agrego un contador y una linea la primera vez.
**Eso no arregla la flakiness: la hace visible.** La proxima corrida que falle
dice cual de las dos cosas fue, que es lo que hoy falta para cerrar el
diagnostico.

### La tanda con la instrumentacion: no reprodujo

| tanda | carga | corridas | fallas |
| --- | --- | --- | --- |
| 1 | sin controlar | 10 | **2** |
| 2 | sin controlar | 12 | 0 |
| 3 | controlada (`load` 0.17—0.29) | **30** | **0** |

**52 corridas, 2 fallas** en total. Y **0 de 30 con la maquina quieta**, las 30
identicas entre si: 38 lineas de cliente, 123 relays, cero descartes.

La instrumentacion del descarte **nunca disparo** — pero tampoco tuvo ocasion,
porque no hubo ninguna falla que observar. No aporta nada sobre la causa; lo
unico que dice es que esta vez no paso.

**Lo que 0 de 30 permite afirmar, y lo que no.** Por la regla de tres, con cero
eventos en 30 intentos la cota superior al 95% es **10%**: con la maquina quieta
la tasa esta por debajo de eso. No permite decir que sea cero, y **no permite
decir que se arreglo**: entre la tanda 1 y la 3 el unico cambio de producto fue
el `printf` del descarte, que no se ejecuto ni una vez.

**Falta el brazo del experimento que decide.** Las dos fallas que si vi cayeron
en la tanda sin carga controlada. Eso es *compatible* con que la carga del host
sea el disparador — y en este mismo arbol la carga ya movio un numero (el piso
de ciclos del fastpath, §9l) — pero no lo prueba: nunca se corrio el brazo
complementario, una tanda con carga ALTA deliberada. Sin eso, "es la carga" es
una hipotesis con evidencia circunstancial, no un resultado.

### Estado

**Sin cerrar, y ahora tambien sin reproducir.** No es lentitud, no es el FS, no
es el orden de la bateria, no es el estado captive, la respuesta se genera
correctamente, y con la maquina quieta no aparece en 30 intentos. El proximo
paso que aporta informacion es el brazo de carga alta; una tanda mas de carga
baja no agrega nada.

**Para la mesa el riesgo es menor de lo que parecia.** La tasa relevante es la
de una maquina dedicada y quieta, que es la condicion de un stand: por debajo
del 10%, y no observada en 30 corridas. La mitigacion de `tools/demo-ssh.sh`
— reconocer la forma y decir que hay que correrlo de nuevo — sigue puesta.

Para la mesa hay mitigacion: `tools/demo-ssh.sh` reconoce la forma exacta
— credencial capturada y canario disparado, pero sin transcripcion — y avisa
que es esto y que hay que correrlo de nuevo, en vez de un INCOMPLETE pelado que
parece que el producto no engaño.

## 9p — execve saltaba al entry de un binario sobre el texto de otro

**El sintoma.** Despues de arreglar el fork (9n), `gate-shell-trusted` seguia en
rojo con otra falla: 8 VMFault en `0x4038b1`, `addr=0x0 ifetch=0 fsr=0x6` — una
**escritura a puntero nulo**.

**`0x4038b1` es el entry point de busybox.** Y los bytes ahi no eran los suyos:

```
[doom-dbg] rip-bytes: 2e 00 00 00 e8 d6 09 e0 00 ...   <- deberia ser 48 31 ed
```

**La cadena, del serial:**

```
TEXT lifetime · owner slot=1 pid=2 -> sharer slot=2 pid=3 · 0x400000..0x600000
[execve] pid=3 image replaced · entry=0x4038b1          <- lsb_release (busybox)
[lucas] FAULT VMFault (slot=2) · faultIP=0x4038b1 addr=0x0
```

`pid=3` forkeo de `pid=2` (CPython corriendo pip) y comparte SU texto RO.
Despues hace `execve` de `lsb_release`. El execve tiene un atajo de reinicio
in-place que evita recargar el TEXT, y su condicion miraba tres cosas del
DESTINO (hay vspace, no es vfork, no es dinamico) y **ninguna miraba que el
texto ya mapeado fuera el del destino**. busybox es estatico, asi que las tres
daban true: salteaba la recarga y saltaba al entry de busybox encima del texto
de CPython.

El comentario de `TUI-A6` justo arriba ya anticipa esta forma para el caso
DINAMICO — *"else it would splat less's DATA over busybox's TEXT and jump to an
unrelocated entry"* — y lo guarda. El caso **estatico -> otro estatico** quedo
afuera.

**El arreglo.** `lucas_elf_image_end()` como huella de que imagen esta mapeada:
CPython `0x1b5d000`, busybox `0x714000`. Dos applets de busybox dan el mismo
valor, asi que el atajo se conserva para el caso que lo motivo (~512 frames por
exec). Si no coincide o no se conoce, cae al reload completo: mas lento y
correcto. Equivocarse hacia ese lado no puede corromper nada.

**Verificado.** La guarda disparo con los valores predichos:

```
[execve] reload COMPLETO · el texto mapeado no es el del destino
         (image_end mapeado=0x1b5d000 destino=0x714000)
```

`gate-shell-trusted`: **PASS, 0 faults** — el rojo que abrio el barrido de gates
queda cerrado. `just smoke` 56/0/0.

### Un susto que resulto ser el arnes

Una corrida de `just smoke` dio 53/3. Los tres eran `sotFS-a·demo`,
`sotShell·grep` y `anomaly·dns-hit`, y la sospecha razonable era que forzar
reloads completos — mi cambio dispara 3-4 veces por arranque FULL, medido —
hiciera mas lenta la bateria y cortara los ultimos pasos.

**No es este cambio**, pero la explicacion que se escribio primero aca tambien
era falsa y se corrige.

Lo verificado: los tres marcadores **estan** en el serial crudo de una corrida
que fallo, en las mismas cantidades que en una que paso. Y **tambien estan en el
normalizado**, con el patron exacto que usa el smoke:

```
MeIGkE (corrida fallida)   norm=95570 lineas · HOLA=1 grep-aws=1 DNS-HIT=2
WkxIbA (corrida sana)      norm=93199 lineas · HOLA=1 grep-aws=1 DNS-HIT=2
```

**La version anterior de este parrafo decia que `serial-normalize.py` los
borraba. Era un error de medicion mio, no del normalizador.** La herramienta
escribe a `<src>.norm` por defecto, NO a stdout; al invocarla como
`serial-normalize.py LOG > salida` lo que quedaba en `salida` era el stdout
vacio, y los ceros que medi eran de un archivo vacio. El normalizador preserva
los tres.

**Asi que el 53/3 sigue sin explicacion.** El log de esa corrida no se conservo
— no llevaba `SMOKE_KEEP_LOG` — y sin el no hay con que cerrarlo. Lo que si
esta acotado: los tres checks son pasos de la bateria de demos, la falla es
intermitente, y el producto emite los marcadores. El proximo 53/3 hay que
agarrarlo **con el log puesto**.

### Y la receta del smoke tapaba el veredicto

`just smoke` pasaba la salida del script por `tail -5`. Cuando el smoke falla,
el script imprime su linea de fallo y **despues** 50 lineas del log de arranque
para diagnostico: con `tail -5` lo unico que sobrevivia eran las ultimas cinco
de ESE volcado, y el veredicto quedaba afuera. Diagnosticar un rojo obligaba a
re-arrancar la maquina entera — que es justo lo que `SMOKE_KEEP_LOG` venia a
evitar. Ahora la salida completa va a un archivo y se muestra el resumen
siempre, mas las lineas de fallo cuando las hay.

## 9q — El unico IOC de la sesion no llegaba al stream de anomalias

Encontrado leyendo el serial de una sesion de atacante real, no por un gate.

**El sitio que detecta la persistencia** (`handlers_fs.c`, un `openat` escribible
sobre una ruta persistence-sensitive) emitia tres cosas: el `printf`, el
`AUDIT kind=0xc0`, y el `sottrace PERSISTENCE_INSTALL`. **Ninguna de las tres es
el stream de anomalias.**

El stream completo de esa sesion era:

```
2x tcp-open · 7x write (todas de .ash_history, benignas) · 5x exec
```

El atacante escribio `/etc/cron.d/persist` y **eso no figura**. Un consumidor que
se alimente del stream — que es el punto de integracion natural — veia la
sesion entera como ruido de shell.

**Arreglado** con `ANOMALY_EV_PERSISTENCE_INSTALL`. Verificado en una corrida:

```
3x 1(write) · 2x 7(tcp-open) · 2x 18(exec) · 1x 21(persistence-install)
```

**El peso es el umbral de Tier 1, no el de Tier 2, y hay una razon.** El sitio
esta gateado a `st->tier == 2`: cuando dispara, la caja ya esta ahi. El evento no
puede promover nada, asi que darle el peso de Tier 2 fingiria una escalada que
no ocurre. Lo que aporta es el registro — que la sesion quede marcada en el
stream y en el WAL — y el score acumulado.

### Dos trampas que costaron una compilacion

**Los `ANOMALY_EV_*` de `include/orch/proto.h` NO estan en orden.** Van 1..8,
despues **16..20**, y recien despues 9..15. Elegir "el siguiente libre" leyendo
el bloque final da 16, que ya es `CRED_ACCESS`. El compilador lo caza como
`duplicate case value`, pero solo porque el switch de nombres los tiene todos;
un enum nuevo que no aparezca en ese switch pasaria en silencio. El proximo
libre real es 21.

**Y `[canary] read` mentia la ruta.** Tomaba `h->entry->path`, lo reducia al
basename con `strrchr`, y lo imprimia detras de un `/etc/` **hardcodeado**:

```
[sottrace] pid=1 FS OPEN  path=/root/.ash_history
[canary]   pid=1 read /etc/.ash_history        <- inventado
[sottrace] pid=1 CANARY   path=/root/.ash_history
```

Tres lineas del mismo evento y una dice otra ruta. Es ademas **la linea que el
operador señala en la demo** ("leyo la carnada"), asi que la contradiccion queda
a la vista de quien mire la pantalla. Venia de cuando todos los canarios vivian
en `/etc`. Los gates que la grepean buscan `read /etc/passwd`, que es la ruta
real, asi que el arreglo no los toca.

### Lo que quedo anotado y NO se arreglo

Del mismo analisis del serial salieron mas cosas, en orden de severidad y sin
tocar:

- **Fuga de eventos forenses en el proceso que importa.** `[forensic] slot=0
  pid=1 events=1364 retained=1024 lost=340`: los hijos retienen 100%, el shell
  — el unico con la sesion completa — pierde 340 por un ring de 1024. La cadena
  hash se calcula igual, o sea chain integro sobre registro incompleto.
- **El contador de canarios no es monotono**: el hijo hereda el contador por
  fork y cada uno incrementa su copia. Y un solo `id` dispara 12 lecturas de
  `/etc/group` (busybox reabre por gid), asi que como score esta dominado por
  el comportamiento de libc.
- **PIDs deterministas por slot**: `child_display_pid=5110` en las cinco forks
  del slot 1. Cinco forks con el mismo PID no ocurre en Linux.
- ~~**El costo de fork crece con la sesion**: la region MMAP del padre va 64 ->
  72 -> 82 -> 89 -> 100 paginas y el high-water no baja.~~ **Falso, ver §9x.**
  Esos numeros salen de un contador que sumaba las paginas SALTADAS junto con
  las copiadas: median la ventana, no el trabajo. Las copiadas son 4 y no se
  mueven. La ventana si crece, y eso quedo medido aparte.
- **Fingerprints de red**: MSS de 256 bytes en salida mientras acepta 1438 de
  entrada, y un paquete por caracter en el eco a cadencia regular.
- `wait4` devuelve reaps espurios del propio padre en el primer comando de la
  sesion.

Cada uno merece su propia medicion antes de tocarse.

## 9r — La cadena forense era inverificable justo cuando se perdian eventos

**El sintoma**, de una sesion de atacante real:

```
[forensic] slot=0 pid=1 · events=1364 retained=1024 lost=340
```

Los hijos retienen 100%; el shell — el unico proceso con la sesion completa —
pierde 340 por un ring de 1024.

**Lo que NO era el problema.** El gap esta declarado a proposito: `lost=` se
imprime, y el comentario del sitio lo dice (*"a forensic report has to state what
it does not have"*). Eso estaba bien resuelto.

**Lo que si.** `chain` pliega **todos** los eventos, incluidos los desalojados,
mientras `entries[]` guarda los ultimos 1024. Un lector con la ventana retenida
**no puede recomputar el fold**: le faltan 340 entradas. El header afirma que
`chain` responde *"was any of it changed"*, y con `lost > 0` no puede
responderlo: queda como un ancla contra la que no se puede anclar nada,
exactamente en las sesiones largas, que son las que importan.

**Y es peor de lo que mostraba esa muestra.** Medido en un arranque de demo:

```
events=48006 retained=1024 lost=46982     <- 2,1% retenido
```

La sesion de la muestra perdia el 25%; esta pierde el 98%. Es el flood de
ENTER/EXIT por syscall, que el header ya reconoce como volumen de
observabilidad y no material forense — pero comparte el ring igual.

### El arreglo: un ancla, no un ring mas grande

`sottrace_ring_t.chain_evicted` — el fold sobre los eventos **ya desalojados**.
Se actualiza en `ring_publish` justo antes de pisar una entrada, y solo con el
ring lleno (`head >= N`), asi que hasta el primer wrap no cuesta nada.

Un lector ahora arranca de `chain_evicted`, pliega las entradas retenidas en
orden, y tiene que llegar a `chain`. **La ventana que si se tiene vuelve a ser
verificable**, sin agrandar el ring ni gastar mas memoria.

El pie forense lo publica:

```
[forensic] slot=0 pid=1 · events=32    retained=32   lost=0     · chain=fe6c13c5… desde=0000000000000000
[forensic] slot=0 pid=1 · events=48006 retained=1024 lost=46982 · chain=018cbe29… desde=748eedc9a966c935
```

`desde=0` cuando no se perdio nada es el valor correcto y no una omision: un
lector que tiene TODO arranca del seed de FNV.

Verificado: `just test-sottrace-unit` y `just test-sottrace-chain` pasan, y las
dos formas (`lost=0` y `lost>0`) salen como corresponde en un arranque real.

### Y despues, el caudal separado del material

La medicion que decidio el diseno:

```
eventos totales en el slot cargado:   48006
material forense de esa sesion:           34
```

canary 5 + isolated-write 6 + persistence 1 + cambios de estado 18 + tier 4.
**0,07%.** El ring de 1024 es TREINTA VECES mas grande de lo que el material
necesita y aun asi lo perdia, porque comparte espacio con volumen de
observabilidad que el propio header ya distingue como otra cosa.

**`sottrace_forensic_ring_t`** recibe solo lo que NO es `SG_EV_SYSCALL_ENTER` /
`SG_EV_SYSCALL_EXIT`, con su propia cadena y su propia ancla. 256 entradas
— 7x el maximo observado — a 256 x 96 B x 9 rings = 221 KB.

**Es aditivo a proposito.** El ring general no cambia: mismos consumidores,
misma cadena, mismo comportamiento; un evento forense queda en los dos. Es el
mismo criterio con el que se arreglo el execve (§9p): equivocarse hacia este
lado no puede romper un camino que ya andaba.

Medido en el mismo arranque que perdia el 98%:

```
slot=0 · events=48006 retained=1024 lost=46982 · desde=ec9d63f2a0fd4b7f
slot=0 · material=6   retenido=6    perdido=0  · desde=0000000000000000
slot=1 · events=812   retained=812  lost=0
slot=1 · material=35  retenido=35   perdido=0
```

La sesion que perdia 46982 eventos **retiene el 100% de su material forense**, y
`desde=0` en todos los rings forenses significa que nunca se desalojo nada: esa
cadena es verificable entera, no solo desde un ancla.

El `perdido=` se imprime igual aunque hoy sea siempre 0. Si algun dia deja de
serlo, el ring forense quedo chico y hay que agrandarlo — y se va a saber, que
es la misma razon por la que `lost=` se imprimia en el general.

### Lo que sigue sin arreglar

Los 46982 eventos del ring general **siguen perdidos**; el ancla los volvio
contabilizables y el ring forense saco el material de esa loteria, pero el
caudal en si no se recupera. Sin medir todavia:

- **Ring dimensionado por rol** para el ring general. El shell es el unico
  proceso con la sesion entera; los hijos retienen 100% con margen.
- **Spill a sotfs al 80%**, que resuelve el caso general en vez de correr el
  limite.

Ninguno de los dos es urgente ahora: lo que se perdia y dolia era el material, y
eso ya no comparte destino con el caudal.

## 9s — Anunciabamos MSS 1460 y mandabamos 256

Encontrado leyendo el serial de una sesion real, como §9q y §9r.

**El SYN-ACK anuncia MSS 1460** (`0x02 0x04 0x05 0xb4` en `tcp.c:54` y
`tcp_fp.c:68`). **El cable jamas mandaba mas de 256 bytes por segmento**, porque
`tcp_send_data` topeaba en `TCP_TX_BUF_SIZE` — un constante que en realidad es
el scratch de E/S del **invitado** (`handlers_net.c`, cinco usos), sin relacion
con el cable.

Medido en la sesion:

```
tx 310 bytes  (256 de payload + 54 de cabeceras)   <- lo que mandabamos
rx 1492 bytes                                       <- lo que aceptabamos
```

Un servidor SSH que fragmenta todo en bloques de 256 mientras anuncia 1460 se ve
**pasivamente, sin tocar nada**, y contradice lo que el propio handshake dice.
El README reclama concordancia TCP/IP con Alpine bajo las sondas evaluadas; esto
no estaba entre ellas.

**El arreglo** separa los dos constantes. `TCP_SEG_MAX 1448` es el segmento del
cable; `TCP_TX_BUF_SIZE` queda para el scratch del invitado, intacto.

**1448 y no 1460** porque emitimos la opcion de timestamps RFC 7323 (12 bytes):
1460 - 12 = 1448, que es el MSS efectivo de un Linux con TS activo. Entra en el
MTU con y sin opciones (1514 y 1502 de frame). Cuesta 1448 x 32 conns = 46 KB de
`tx_buf`, que es la copia para retransmision.

**Y habia un bug latente al lado.** El chequeo del frame era

```c
if (pkt_len > 1500) return -1;
```

y `pkt_len` **incluye los 14 bytes de cabecera ethernet**, mientras 1500 es el
limite del paquete IP: estaba corrido en 14 bytes. Invisible con segmentos de
256, y un rechazo silencioso del segmento de tamaño completo apenas dejaran de
serlo. Corregido a 1514.

**Medido despues:**

```
segmentos de salida: 180, 632, 1060, 1109
```

El banner+KEXINIT de 1109 bytes que salia como 4x256 + 85 ahora sale en **un
solo segmento**, que es lo que hace un servidor real. `just smoke` 56/0/0,
`demo-ssh attack` PASS.

### Lo que queda del mismo hallazgo

**El eco sigue saliendo un paquete por caracter**, a cadencia regular, despues
de que el cliente mando la linea entera de una. Eso tampoco se parece a OpenSSH
manejando tipeo humano. No se toco: hay dos lecturas posibles — el generador de
eco emite por caracter, o el stack esta en stop-and-wait — y distinguirlas pide
instrumentar el punto donde se arma el paquete de eco. Contra la segunda juega
que las respuestas grandes ya salian back-to-back sin esperar ACK, y ahora
directamente salen en un segmento.

### Una leccion de metodo, cara

Al probar este cambio el banner desaparecio y **conclui que habia roto la red**.
Lo revirti. Seguia roto. Biseccione tres commits hacia atras, cuatro ciclos de
build+arranque.

Era la **`sotfs.img` en mal estado**. Con una fresca anda todo, incluido el
cambio que habia descartado.

Esto ya esta escrito en §9h y en las notas de trabajo: *"medir siempre con
`rm -f build/images/sotfs.img`: la imagen reusada da el estado mas favorable y
ya me hizo afirmar dos cosas falsas"*. Estaba anotado por haber pasado antes, y
volvio a pasar — con el agravante de que casi cuesta tirar un arreglo correcto
por evidencia que la propia nota declara poco confiable.

## 9t — El eco iba a un paquete por caracter

El segundo fingerprint de la misma lectura de serial que dio §9s. El cliente
manda la linea entera de una y el servidor la devuelve **caracter por caracter,
a cadencia fija**. Ningun sshd hace eso.

### La sonda que separo las dos causas

Del log solo no se distingue si el generador de eco emite por caracter o si el
stack esta en stop-and-wait. La medicion que lo decide sale de una propiedad que
ya estaba en el codigo: **el pump de net-synth pide hasta 1024 bytes por pull**,
asi que un pull que devuelve 1 PRUEBA que el ring tenia 1 byte.

```
eco slot=0 · pulls=118  de-1-byte=97  bytes=1604  max=1024
```

**97 de 118 pulls devolvieron un byte.** Es el generador. Y `max=1024` descarta
stop-and-wait en la misma linea: cuando hay material, el pump se lleva trozos
grandes.

En el cable eso eran **106 paquetes de exactamente 90 bytes** (66 de cabeceras +
24 de un CHANNEL_DATA de 1 byte cifrado): un tamano identico repetido 106 veces
a ritmo parejo.

### Por que pasa, y por que un sshd real no lo tiene

`busybox lineedit` hace su propio eco en modo raw: un `write(1,&c,1)` por tecla.
Cada write empujaba 1 byte al ring y el pump le ganaba la carrera.

Un sshd real no coalesce nada **porque el eco no lo hace el**: lo hace la linea
de disciplina del tty, DENTRO del write al pty maestro, y sshd despues lee de
una todo lo que se acumulo. No tenemos line discipline, asi que hay que
reproducir su efecto.

**El arreglo** acumula por ranura de ring y suelta cuando el box se estaciona
esperando entrada (`SOTBOX_STATE_WAITING_FOR_CONSOLE`). El disparador es
semantico, no un timer: un timer seria cambiar una cadencia fija por otra.

Va **por ranura de ring y no por sotbox** porque el shell y los hijos que lanza
comparten ring, y un buffer por sotbox les intercalaria la salida.

```
                    antes     despues
pulls del pump        118           8
de 1 byte              97           0
paquetes de 90 B      106           2
bytes                1604        1598
```

Motivos de flush medidos: `park=7 · buffer-lleno=1 · fin-de-sesion=1`.

**Lo que NO cambia, a proposito:** el tecleo humano de verdad sigue dando un
paquete por caracter, porque cada tecla llega sola y el box se estaciona
enseguida. Eso es lo correcto: es lo que hace un sshd real. El arreglo reproduce
la semantica del tty, no simula coalescing.

### Tres errores en el camino, y el peor fue el "seguro"

**1. El disparador estaba en un camino que no se recorre.** Lo puse en el read
de consola que no encuentra nada. Medido: `read=0` de 117 flushes. busybox hace
`poll(stdin)` y recien despues `read`, o sea que se estaciona ANTES de llegar a
un read vacio. La primera version compilo, paso el demo y **no movio la aguja**:
97 pulls de 1 byte antes y despues.

**2. La red de seguridad era el bug.** Le habia agregado un flush en la rama
ociosa del fault loop, con una regla de dos visitas que parecia conservadora:
soltar solo si el pendiente no crecio desde la visita anterior. La rama ociosa
se visita muchas veces entre dos syscalls del invitado, asi que un pendiente de
1 byte llegaba siempre a la segunda visita sin cambios.

```
eco-flush slot=0 · full=1/0 read=0/0 focus=0/0 idle=116/97 eof=0/0
```

**El "seguro" hacia el 99% de los flushes y reproducia exactamente el
fingerprint que venia a sacar.** Lo puse por un caso angosto que ni siquiera
estaba medido; costo un arreglo entero que parecia andar.

Los dos aparecieron solo por instrumentar el MOTIVO de cada flush. Mirando el
resultado nomas, la conclusion disponible era "el arreglo no sirve".

**3. Medi una imagen vieja.** Encadene `just build; just demo-ssh` con `;` en vez
de `&&`. El build fallo al linkear y el demo corrio igual sobre la imagen
anterior, imprimiendo numeros perfectamente plausibles. Misma familia que §9s:
el arnes contesta con seguridad sobre algo que no midio. (El link fallo porque un
borrado por rango de texto se llevo puesta `lucas_shell_out_write`, que habia
quedado justo entre las dos anclas del slice.)

### Lo que queda

Un HIJO que escribe poco y despues tarda, mientras el shell espera en `wait4`:
esos bytes salen cuando el hijo termina y el shell se estaciona. Cerrarlo pide un
disparador atado a que el hijo se bloquee, no al reloj del fault loop — que es
justo lo que acaba de salir mal.

La sonda de motivos queda puesta: es la chequera del arreglo. Si `park` deja de
dominar, el eco se volvio a partir.

## 9u — virtio-blk: un TIMEOUT de escritura, intermitente

Encontrado verificando §9t, no buscandolo.

Una corrida de `just smoke` dio 55/1 con `RWBIN· selftest ... (MISSING)`. El log
conservado dice otra cosa que "falta un marcador":

```
[rwbinstore] ready · 0 entries (empty · fresh region)
[virtio-blk] write sector 524288 TIMEOUT · status still 0xFF
[rwbinstore] selftest FAILED
```

**El dispositivo de bloque nunca escribio el byte de estado.** El selftest de
rwbinstore (escribir 4 bytes y releerlos) es solo la primera victima; lo que
fallo es la capa de I/O.

Reproducibilidad medida: **1 de 2** corridas con la misma build e imagen fresca,
y 0 de 8 en los logs guardados anteriores. Intermitente, no determinista, y NO
lo introdujo el cambio de §9t (el selftest corre en el bootstrap, mucho antes de
que exista una sesion SSH; y la segunda corrida de la misma build dio 56/0/0).

**El gate ademas lo reporta mas debil de lo que es.** Busca el marcador de OK,
asi que un FAILED explicito se lee como "MISSING": un rojo real disfrazado de
hueco.

### Dos hipotesis, las dos refutadas midiendo

**1. La primera escritura a una zona sin asignar.** 524288 x 512 = 256 MiB
exactos, el arranque de la region de rwbinstore: sonaba a que el host tenia que
reservar bloques antes de escribir. Medido sobre la imagen recien hecha:

```
aparente=553648128  real=553648128
```

**La imagen no es sparse**, esta enteramente asignada. No hay bloques que
reservar y la hipotesis no se sostiene.

**2. Congestion de E/S del host.** La corrida que fallo venia justo despues de
un build completo, con 528 MiB de imagen recien escrita todavia bajando a
disco. Medido: 4 arranques con 12 GB de escritura concurrente con `fsync` al
MISMO filesystem que la imagen. **Ninguno cruzo el presupuesto.**

(El primer intento de esta prueba no midio nada: puso el lastre en `/tmp`, que
aca es tmpfs, o sea RAM y cero E/S a disco, y encima pasaba el tamano del tmpfs
asi que los `dd` fallaban en silencio.)

En total **12 arranques con imagen fresca sin una sola reproduccion**, con los
mismos flags de QEMU que usa `smoke` (verificado, no supuesto). La frecuencia
observada es de 1 en ~20.

### Lo que si se hizo

El bucle de espera estaba **duplicado identico** en el camino de lectura y el de
escritura, con un presupuesto de ~2 s y un `break` que declaraba TIMEOUT y
devolvia -1. Para una escritura eso es perder el dato.

Y el presupuesto es una apuesta sobre la velocidad del host. El comentario
original del bucle ya contaba que se habia tenido que subir una vez, del lado de
la lectura, por exactamente esta razon: **es la segunda vez que la constante
queda corta**, en un anfitrion que ademas es virtualizacion anidada (§9n).

Ahora hay un solo `blk_wait_status`, y el presupuesto de 2 s dejo de ser el
final del camino: es un aviso. Al cruzarlo se sigue esperando hasta un limite
duro de ~25 s y se reporta cuanto tardo de verdad.

```
[virtio-blk] write sector N lento · paso el presupuesto de 5000 Mciclos · sigo esperando
[virtio-blk] write sector N completo igual · 7431 Mciclos
```

Esas dos lineas convierten la proxima aparicion en un diagnostico en vez de un
misterio: si completa tarde, el umbral era el bug y estabamos tirando una
escritura buena; si no completa nunca, el dispositivo se colgo posta y es otra
cosa. Los tiempos van en Mciclos y no en ms a proposito: la frecuencia del TSC
bajo virt anidada es justo lo que no sabemos, y convertir seria inventar
precision.

### Y a la primera corrida contesto

No hizo falta esperar a que se repitiera la falla original. En el arranque
siguiente, uno **sano**, que dio 56/0/0:

```
[virtio-blk] read sector 553008 lento · paso el presupuesto de 5000 Mciclos · sigo esperando
[virtio-blk] read sector 553008 completo igual · 6315 Mciclos
```

**6315 Mciclos contra un presupuesto de 5000: 1,26x por encima, y completo
perfecto.** Con el codigo viejo esa lectura devolvia -1 y TIMEOUT, en una
corrida que por lo demas paso entera.

Eso confirma la clase del problema sin necesidad de reproducir la escritura
original: **el presupuesto de 2 s se cruza en operacion normal en este
anfitrion**, y lo que estaba del otro lado del `break` no era un dispositivo
colgado sino una operacion sana un poco lenta. La escritura del sector 524288
que empezo todo esto era casi con seguridad lo mismo, del lado de write.

Lo que sigue sin saberse es por que ESA operacion en particular paso de los
~25 s — o si los hubiera pasado, porque el codigo viejo cortaba a los 2 y no
habia con que saberlo. Si vuelve a aparecer, ahora el log distingue las dos
cosas.

Nota al margen medida en el camino: `sotNet-b-4` aparece como "no ejercitado"
de forma intermitente porque su fixture (`udp-send`) a veces no llega a
arrancar — 2 de 3 corridas sobre el mismo build. La suite hace bien en no
llamarlo falla, pero un fixture que no arranca 2 de cada 3 veces tampoco esta
sano. Sin diagnosticar, aparte de esto.

El log del arranque que fallo se conservo por `SMOKE_KEEP_LOG` (§9o), que es
para lo que se dejo puesto por defecto: sin eso esto era un numero en un resumen
y nada mas.

## 9v — Los pids que ve el atacante: uno cerrado, dos abiertos

Punto 4 del analisis de sesion que dio §9s y §9t. Medido contra un atacante
real en la sesion, no leido del codigo:

```
echo $$             -> SHELL=5110
sh -c 'echo $$'     -> HIJO=43465
sh -c 'echo $$'     -> HIJO=43465
sh -c 'echo $$'     -> HIJO=43465
```

Son **tres tells distintos**, no uno:

1. **Tres hijos consecutivos con el mismo pid.** Ningun sistema real hace eso, y
   se ve sin comparar contra nada.
2. **Los mismos numeros en toda instalacion de sotOs**, para siempre. La semilla
   era una constante de compilacion y el header la documentaba como virtud
   ("reproducible by design"). Quien vio un sotOs reconoce cualquier otro.
3. **`$$` y `ps` no coinciden para los hijos, y los muertos siguen listados.**

   *Correccion:* esta entrada decia "el proceso del atacante no aparece en
   `ps`". **Era falso.** La medicion que lo sostenia estaba cortada con
   `head -12` y el shell quedo fuera del recorte. Con el `ps` entero:

   ```
   37207 root  busybox      ← el shell: $$=37207, coincide
   41082 root  sh           ← los tres `sh -c`: $$ les dijo 38954 a los tres,
   10865 root  sh              ps los muestra como 41082 / 10865 / 13397,
   13397 root  sh              y siguen listados despues de haber salido
   ```

   Tres numeros para el mismo proceso segun a quien se le pregunte, y fantasmas
   de procesos ya cosechados.

La causa de fondo de 1 y 3 es `synthetic_pid = slot + 1` (`fork.c:1019`): **el
"pid" es el numero de ranura**, no una identidad de proceso. Con 8 ranuras hay 8
pids posibles, y dos procesos que pasan por la misma ranura son indistinguibles.

### Lo que se cerro

**El 2.** `sotos_pid_display` pasa a tomar la semilla por parametro
(`sotos_pid_display_keyed`) y orch la siembra en el bootstrap desde el pool de
entropia. Medido, dos arranques del mismo binario:

```
arranque 1:  SHELL=1841  HIJO=56445
arranque 2:  SHELL=8048  HIJO=5452
```

Es cosmetica anti-fingerprint, no material de clave, asi que con el pool
degradado usa un fold de rdtsc en vez de rehusarse: quedarse con la constante de
compilacion (la misma en toda instalacion) es estrictamente peor que un rdtsc.
Y **no toca el stream de arc4random**, que es la razon por la que pidrand existe
separado: las tiradas de ASLR quedan donde estaban.

El mapa sigue siendo **puro sobre synthetic_pid dentro de un arranque**, que
resulta ser la propiedad que sostiene todo lo demas.

### Lo que NO se cerro en este commit (cerrado despues, §9w)

**El 1 y el 3 siguen ahi.** Se intento cerrarlos con una generacion por ranura:
el mapa pasaba a ser `(semilla, ranura, generacion)` y la generacion subia al
entregarle la ranura a un proceso nuevo. Contra el atacante **funcionaba** (tres
hijos con pids distintos). Contra el arranque:

```
smoke 30 passed, 9 failed, 17 not exercised     (contra 56/0/0)
```

Se parchearon dos sintomas, sin exito las dos veces:

- **wait4 devolvia un pid recomputado.** El pid de un hijo muerto se recalculaba
  desde su ranura; si la ranura ya se habia reasignado, el padre recibia el pid
  del proceso NUEVO. Se paso a anotar el display en la entrada de zombie.
- **La traduccion display->synthetic fallaba.** El barrido inverso solo mira
  ranuras vivas, asi que un objetivo de espera que era un hijo ya muerto no se
  traducia: `wait4 PARKED · pid=2 (slot=1) waiting_for=27123` — un display pid
  guardado como synthetic. Se le agrego la tabla de zombies.

Despues del segundo parche seguia en 30/9/17. **Ahi se dejo de parchar y se
aislo**: con el bump de generacion desactivado y todo lo demas puesto, `smoke`
vuelve a 55/1. **La causa es el mecanismo, no los sintomas encontrados.**

La pureza del mapa la usan mas lugares de los que se localizaron — al menos
procd (que mintea su propio pid), `/proc`, el `display_pid == 0` que lee
sotshell, y los pids fuera de rango de synth-fork y del selftest REAP_TEST, que
`sotbox_pid_display_of` deja pasar crudos y `sotos_pid_display` hashea igual.

**Cerrar 1 y 3 pide una identidad de proceso de verdad**, no una generacion
pegada al mapa: un contador monotonico por proceso, con su ciclo de vida, del
que `synthetic_pid`, el display y el pid de procd sean vistas. Eso es un cambio
de diseno y no se deja a medio andar antes de Londres.

### El gate verificaba el tell

`smoke-procd.sh` afirmaba `display(1)=43465 display(2)=5110`: comparaba contra
los valores literales, o sea que **el gate verificaba que los pids fueran los
mismos en toda instalacion** — exactamente el tell. Ahora afirma la propiedad
que si tiene que valer, que es de la que depende el mapa inverso:

```
[pidrand] selftest · 8/8 distintos · 0 fuera de rango · semilla de arranque (hw=1)
```

Un gate que fija valores donde el producto necesita variedad es la misma familia
que el de §9u, que leia un FAILED explicito como marcador ausente.

## 9w — Identidad de proceso: los tres tells de pid, cerrados

Continuacion de §9v. Ahi quedaron abiertos el (1) tres hijos consecutivos con el
mismo pid y el (3) `$$` contra `ps`, porque el intento de cerrarlos con una
generacion por ranura rompia el arranque y no se sabia por que.

### La causa que faltaba

Estaba en `fork.c`, al lado de la asignacion del pid:

```c
child->synthetic_pid = slot + 1;
sotbox_clear_zombie(child->synthetic_pid);
```

**Al reusar una ranura se borraba el zombie de su ocupante anterior.** Con el
mapa puro eso era invisible: el padre esperaba al hijo A (ranura 1), A moria, el
padre lanzaba B (ranura 1 otra vez, zombie de A borrado), `wait4(A)` se traducia
a "ranura 1" = B vivo, el padre esperaba a B, y cuando B moria `wait4` devolvia
**el mismo display que A**. El padre cobraba la salida de B como si fuera la de A
y nadie se enteraba. Con generacion A y B eran distintos, la traduccion no
encontraba a nadie y quedaba `waiting_for=27123` para siempre.

O sea: la tabla de zombies y todo el matching de `wait4` estaban indexados por
ranura, y **la ranura no es una identidad de proceso**. Ningun parche encima del
mapa iba a arreglar eso; por eso fallaron los tres de §9v.

### El diseno

- **`st->proc_id`**, monotonico, lo asigna `sotbox_alloc_slot` — el unico punto
  por el que pasa todo proceso (fork, vfork, spawn, l1). `synthetic_pid = slot+1`
  sigue siendo el handle de ranura para badges, procd, WAL y el operador.
- **El display sale de `proc_id`** (`sotbox_pid_display_for`), y es
  **secuencial desde una base por arranque**: N, N+1, N+2, como `last_pid++` en
  Linux. Un salto aleatorio por fork era otro tell. Base en [1000, 20000), por
  encima de los demonios de la persona y por debajo de pid_max; envuelve en
  32768 como el kernel.
- **La tabla de zombies anota `proc_id` y `display_pid` al morir**, y
  `sotbox_reap_x` matchea por identidad. `wait4` traduce su argumento a
  identidad (`sotbox_pid_arg_to_key`: vivos primero, zombies despues); `kill`
  sigue traduciendo a ranura porque su objetivo esta vivo por definicion.
- **Fuera el `clear_zombie` del fork.** El zombie del ocupante anterior sigue
  siendo cosechable por su padre. Para que la tabla no se llene con hijos que
  nadie espera, al morir un proceso se van con el los zombies cuyo padre era —
  lo que hace init al adoptarlos y cosecharlos.
- **Los procesos cosechados no se listan.** `truth_list_*` renderizaba toda
  entrada valida de procd sin mirar el estado: `DEAD` salia como `S`. Eran los
  fantasmas del `ps`. Un `ZOMBIE` de verdad si se lista, como `Z`.

### Medido

```
                         antes                     despues
tres `sh -c 'echo $$'`   43465 43465 43465         2122 2123 2124
otro arranque            43465 43465 43465         16259 16260 16261
el shell en ps           37207 busybox (si)        2121 busybox (si)
los hijos en ps          41082 10865 13397         (ya salieron: no estan)
                         y $$ les habia dicho 38954
procesos en ps           20 = 16 persona + shell   17 = 16 persona + shell
                             + 3 fantasmas
```

`just smoke` **56/0/0** a la primera con el diseno completo; `just demo-ssh` **PASS**.

### Lo que queda, con nombre

- **Un zombie sin cosechar se lista con un pid del hash de procd**, no con el
  display que `$$` le dio: procd no conoce el display y la ranura ya esta libre.
  En uso normal del shell no aparece (busybox cosecha enseguida); un `nohup x &`
  seguido de `exit` lo produce. Cerrarlo pide que procd reciba el display en el
  anuncio de fork.
- **La identidad del PADRE sigue siendo la ranura** (`parent_pid = parent_slot+1`
  en los tres sitios que registran una salida). Si el padre muere y su ranura se
  reusa antes de que el hijo salga, el zombie se atribuye al nuevo ocupante.
  Preexistente, y mas angosto que antes: ahora el hijo huerfano se cosecha al
  morir el padre.
- **El atajo de synth-fork en `wait4`** (`lucas_proct_find_synthetic_pid`)
  compara el argumento contra el pid de procd, que es otro espacio. Preexistente;
  no se toco.
- **El gate `smoke-procd` afirma `8/8 distintos · 0 fuera de rango`**, que con
  display secuencial es trivialmente cierto. Verifica la envoltura, no la
  variedad. Un gate mejor compararia la base entre dos arranques.

## 9x — El fork no se encarece: el contador mentia

Punto 7 del analisis de sesion (§9q). La afirmacion era que el costo de fork
crece con la sesion, con la region MMAP del padre yendo 64 -> 72 -> 82 -> 89 ->
100 paginas. **Es falsa, y el que la produjo fue el diagnostico mismo.**

### El contador sumaba lo que no hacia

```c
static int copy_page_res(...) {
    seL4_CPtr p_frame = vspace_get_cap(parent, page_vaddr);
    if (!p_frame) return 0;  /* not mapped · skip silently */
    ...
}
...
if (copy_page_res(parent, child, p, res) == 0) ++copied;
```

Una pagina **saltada** devolvia 0, igual que una copiada, y `copy_region`
contaba `== 0`. Asi que `N pages copied` era **el tamano de la ventana**, no el
trabajo hecho. La ventana `[0x40000000, mmap_high_water)` si crece, el contador
crecia con ella, y de ahi salio la conclusion.

### Lo que pasa de verdad

Sonda por fork (rdtsc, ventana, copiadas de verdad, mmaps/munmaps del padre),
40 comandos `sh -c :` sobre una sesion SSH:

```
 1  189 Mciclos · ventana=36 pag  · copiadas=4 · mmaps=6  munmaps=1
 2  152 Mciclos · ventana=53 pag  · copiadas=4 · mmaps=7  munmaps=2
 3  178 Mciclos · ventana=71 pag  · copiadas=4 · mmaps=8  munmaps=3
...
38  197 Mciclos · ventana=506 pag · copiadas=4 · mmaps=43 munmaps=38
39  154 Mciclos · ventana=518 pag · copiadas=4 · mmaps=44 munmaps=39
40  130 Mciclos · ventana=529 pag · copiadas=4 · mmaps=45 munmaps=40

n=40   primera mitad 157.9 Mciclos   segunda mitad 148.3   global 153.1
copiadas: 40 de 40 en 4
```

- **Las copiadas son 4, las 40 veces.** El trabajo real no crece.
- **El tiempo no tiene tendencia**: la segunda mitad de la serie sale MAS RAPIDA
  que la primera. En virtualizacion anidada (§9n) el ruido por fork es mayor que
  cualquier diferencia que hubiera.
- **La ventana si crece**: 36 -> 529 paginas, ~+12 por comando, y no baja nunca
  aunque cada `mmap` tenga su `munmap` (la serie los muestra 1:1).

O sea: `mmap_high_water` solo sube, y la ventana que `copy_region` recorre crece
linealmente con la sesion. Pero recorrer una pagina no mapeada cuesta un
`vspace_get_cap` y nada mas: **el costo es O(ventana) en busquedas y O(1) en
copias**. A 529 paginas no se nota; se notaria en una sesion de miles de
comandos.

### El gate media el numero equivocado

`tools/ls-churn-oom-gate.sh` afirma en su check (c) que ese conteo no crece mas
de 64 entre la primera fork y la ultima: llevaba afirmando algo sobre la ventana
creyendo que era sobre las copias. El mismo gate, la misma carga de 50 forks,
antes y despues del arreglo:

```
HEAD      INFO · region MMAP pages copied: first=180 last=180 delta=0
arreglado INFO · region MMAP pages copied: first=4   last=4   delta=0
```

180 era la ventana; 4 es el trabajo. Los dos dan PASS, pero solo uno mide lo que
el gate dice medir.

Es la tercera vez en esta tanda que un gate verifica algo distinto de su nombre
(§9u leia un FAILED explicito como marcador ausente, §9v fijaba los pids que el
producto necesitaba variar). El patron es el mismo: la asercion se escribio
mirando la salida que habia, no la propiedad que importa.

### Y de paso, un rojo

El mismo gate falla su check (d):

```
FAIL (d) · regular arena reclaimed nothing (max reused=0, [munmap] reclaim x711)
```

Se verifico que no lo introdujo ESTE cambio corriendo el gate sobre HEAD limpio
(`ce76764`), que da el mismo `reused=0`. **Pero eso no lo volvia preexistente**:
resulto ser una regresion introducida antes, en esta misma tanda, y ni siquiera
en el producto. Ver §9y.

### Lo que cambia en el codigo

`copy_page_res` devuelve 0 = copiada, 1 = saltada, -1 = error, y `copy_region`
cuenta las dos cosas. La linea de log conserva el texto `N pages copied` (hay
greps colgados de el, incluido el del gate) y agrega lo que faltaba:

```
[fork]   region MMAP: 0x40000000..0x40211000 · 4 pages copied, 525 saltadas (ventana 529 pag)
```

### Lo que queda abierto

- **`mmap_high_water` nunca baja.** Bajarla al desmapear el tope, o llevar una
  lista de rangos vivos, saca el O(ventana). No se hizo: es un cambio en el
  asignador y lo medido dice que hoy no cuesta nada. Queda con su tasa (~+12
  paginas por comando) para que se pueda decidir con un numero y no con una
  impresion.
- **El check (d) del gate**, arriba.
- **La sonda `[fork-costo]` queda puesta.** Es lo que convierte "parece mas
  lento" en una serie. Si `mmap-copiadas` deja de ser constante, el fork empezo
  a copiar de verdad, y ESE es el hallazgo que este punto buscaba.

## 9y — El reclaim andaba: lo roto era como el gate lo leia

`tools/ls-churn-oom-gate.sh` fallaba su check (d) con `max reused=0` mientras
`docs/evidence/reap-resource-single-operation.md` registra `reused=13`. Parecia
que el reclaim de la arena liviana habia dejado de reusar frames.

### La sonda que lo desarmo

`reused` sola no distingue **"nadie devolvio frames"** de **"se devolvieron y
nadie los tomo"**. Dos contadores mas parten la pregunta: `pedidos4k` (pedidos
de frame de 4 KiB a esa arena) y `empujados` (frames que el munmap le devolvio).

```
[arena] revoke ut=28 · reclaimed (+swept 462 cslots) · DIAG peak retyped=169
        reused=13 pedidos4k=182 empujados=18
```

**`reused=13`.** El reclaim funcionaba perfecto, y el numero estaba en el log, en
las 8 lineas de revoke del mismo arranque que el gate reportaba como 0.

### Por que el gate no lo veia

Tomaba **la linea anterior** al `destroy` (`grep -B 1`) y esperaba encontrar ahi
el revoke. Lo que hay de verdad:

```
[forensic] slot=1 pid=2 · material=12 retenido=12 perdido=0 · chain=...
[p2a] destroy slot=1 pid=2 · arena revoked
```

Esa linea `[forensic]` **la agregue yo** al separar el material forense del
caudal (§9r). Quedo en el medio, la ventana `-B 1` dejo de alcanzar al revoke,
y el check empezo a devolver vacio — que el gate lee como 0.

Y la adyacencia nunca fue una propiedad: el `[p2a] destroy` se imprime ~70 lineas
DESPUES del `[arena] revoke` (`sotbox_table.c`: el revoke al principio de la
destruccion, el log al final). Que cayeran juntos dependia de que nada mas
estuviera logueando en el medio, en un serial que ademas empalma (§9p). El gate
no se rompio: siempre estuvo apoyado en una coincidencia.

Es exactamente la trampa anotada como `gate-marker-prefix-collision`: **una linea
de log nueva puede mover en silencio lo que un gate mira.** La escribi despues de
que pasara, y volvio a pasar.

### El arreglo

`[arena] revoke` **lleva el pid en su propia linea**, asi que el check no depende
de que haya al lado:

```
[arena] revoke pid=2 ut=28 · reclaimed (+swept 462 cslots) · DIAG peak
        retyped=169 (=0MiB) reused=13 pedidos4k=182 empujados=18
```

`sotbox_arena_revoke()` toma el pid (4 sitios de llamada, todos lo tenian a
mano). Sin eso, la linea del revoke no se podia atribuir a ningun sotbox — que
es una carencia del diagnostico, no solo del gate.

El scope por pid se mantiene sin la ventana: `[arena] revoke pid=` y
`[arena] heavy revoke pid=` son prefijos distintos, asi que filtrar por el
primero ya excluye al pesado — un box pesado no puede tapar una regresion del
camino liviano, que era la razon del scope.

Resultado:

```
INFO · light-arena revoke max reused=13 · [munmap] reclaim events=95
PASS (d) · the regular arena recycled frames (reused=13) + [munmap] reclaim fired (x95)
=== LS-CHURN OOM: PASS ===
```

### Lo que corrige de lo ya escrito

§9x decia que el rojo del check (d) "no lo introdujo este cambio, verificado
sobre HEAD limpio". Era cierto de los cambios de fork, y **enganoso igual**: la
corrida limpia daba el mismo rojo porque la causa — la linea forense — ya
estaba commiteada. Verificar contra HEAD prueba que el cambio en curso es
inocente; no prueba que el defecto sea ajeno.

Los dos contadores nuevos quedan en la linea del revoke. `empujados ~= reused` es
la salud del reclaim: si se separan, la free-list dejo de drenarse.

## 9z — Cuanta flakiness tiene `just smoke`, medido

Durante esta tanda cada corrida de `smoke` parecia fallar un chequeo distinto
— rwbinstore, udp-send, canary, dns-lookup — y eso me hizo perder tres
rondas persiguiendo rojos que no eran regresiones. Pero "parecia" no es un
numero, y esas corridas eran de builds distintas. Medicion: **12 corridas de la
MISMA build, imagen fresca cada una.**

```
corridas=12   con-falla=1   con-no-ejercitado=1

  1  virtio-blk · read      (la unica falla)
  1  sotFS-theta · fixture  (no ejercitado, rc=0)
```

**10 de 12 limpias, y una sola falla real.** La impresion de "cada corrida falla
otra cosa" era un artefacto de comparar corridas de builds distintas: bastante
menos grave de lo que yo venia diciendo, y vale corregirlo.

### La unica falla no era del producto

El log del arranque quedo conservado (`SMOKE_KEEP_LOG`, §9o). Los 15 `read
sector N OK` estan y el dispositivo anduvo perfecto. Lo que fallo es el ancla:

```
[virtio-blk] read sector[ 0 OK · first 16 bytes: 42 4c 54 53 ...
```

Un `[` suelto entre `sector` y `0`: el serial empalmando (§9g). Y
`serial-normalize` **no puede repararlo**, porque detecta al intruso por su
marcador `[tag] ` y este no tiene ninguno — el caso que el propio script
documenta como no cubierto.

### La regla que faltaba

Ese chequeo ya se habia caido antes por un empalme, y la respuesta habia sido
**acortar el ancla**: de `read sector 0 OK · first 16 bytes:` a `read sector 0
OK`. Volvio a caerse igual.

**Acortar no defiende.** El empalme puede caer en cualquier byte de lo que
quede, y un ancla mas corta sigue siendo una sola aparicion que un solo empalme
alcanza. Lo que defiende es que el ancla **se repita**: un arranque emite 15
`read sector N OK`, asi que un empalme daña una y quedan 14.

```
                             sobre el log que fallo
read sector 0 OK          -> no matchea
read sector [0-9]+ OK     -> matchea
```

No se pierde lo que el chequeo afirma. Una lectura de bloque que completa prueba
la virtqueue entera (request encolado, status escrito, datos leidos), y que
fuera el sector 0 no lo verificaba nadie: un grep no mira el orden.

Es la tercera regla de la lista que ya vive en `scripts/smoke-l1-l8.sh`, junto a
"no incluir el prefijo `[tag] ` si el interior ya es inconfundible".

### Lo que queda

- **`sotFS-theta · fixture` no ejercitado, 1 de 12.** Como `sotNet-b-4` (§9v):
  un fixture que a veces no arranca. La suite hace bien en no llamarlo falla,
  pero un fixture que no corre 1 de cada 12 veces tampoco esta sano. Sin
  diagnosticar.
- **El 4.5% de empalmes que `serial-normalize` no cubre** sigue ahi. La defensa
  de arriba es por ancla, no general: cualquier chequeo que dependa de UNA sola
  linea es vulnerable. Vale revisarlos con ese criterio cuando haya tiempo.
- **Una corrida sigue sin ser un veredicto**, aunque por un margen mas chico del
  que yo venia diciendo: ~8% de rojo espurio por corrida en esta build.

## 9aa — Cuantas anclas de la suite dependen de una sola linea

§9z arreglo UN ancla que un empalme del serial habia partido, y dejo la
pregunta general abierta: **cuantos de los 56 chequeos estan colgados de una
sola linea.** `tools/smoke-anchor-sweep.py` lo cuenta sin arrancar nada, contra
un log sano.

```
=== ANCLAS DE UNA SOLA APARICION (32 de 56) ===
=== PRECONDICIONES DE UNA SOLA APARICION (12) ===
```

**32 de 56.** Y lo mas caro no son esas: son las 12 precondiciones. Un ancla
perdida da FALLA, que se ve. Una precondicion perdida da **'no ejercitado'**,
que la suite trata como benigno — un resultado real convertido en silencio.

### La concentracion

`sotos> validate` era la precondicion de **SEIS** chequeos a la vez
(A3-round-trip, L7-canary, L7-tier2, L8-canary-log, sotFS-e-mirror,
g-Phase-3-D-loop). Un empalme en esa linea apagaba los seis. Ya habia pasado:
el propio script lo cuenta, "una corrida dio 42/1/11 contra 49/0/5 con el mismo
codigo y las mismas imagenes".

### El arreglo, y por que ademas es mas correcto

Donde habia una alternativa repetida, se cambio:

```
`sotos> validate`        -> `[validate] `    1 -> 7 apariciones   (6 chequeos)
`sotos> ransomware-demo` -> `[ransom] `      1 -> 5
`[dns] (HIT|MISS) ·`      -> `[dns] `         1 -> 5
```

Precondiciones de una sola aparicion: **12 -> 4**.

Y no es solo robustez. `sotos> X` es **el eco de lo que se tecleo**: prueba que
el comando se escribio, no que haya corrido. El marcador que emite el comando
prueba que corrio. La precondicion vieja era la peor de las dos en las dos
dimensiones.

Verificado ademas que ninguno de los tres marcadores aparece ANTES de su
comando en el log (`[validate]`: 0 apariciones previas), asi que no puede dar
por ejercitado un camino que no se recorrio.

### Las que quedan, y por que no se tocan

Cuatro precondiciones y 32 anclas siguen con una sola aparicion, y **no se
arreglan eligiendo mejor**: nombran eventos que pasan una sola vez.
`[root] bootstrap OK` sale una vez porque el arranque pasa una vez; hacerlo
repetir seria cambiar el producto para complacer al arnes.

Para esas la defensa no es el ancla sino **la cobertura de
`serial-normalize`**, que hoy deja fuera el ~4.5% de los empalmes: los que no
arrancan con un marcador `[tag] `, como el `[` suelto que causo §9z. Ese es el
trabajo que de verdad cierra esta clase, y no se hizo.

Las cuatro, con nombre:

- `L6-silenced` (x2) — la precondicion `[silenced]` ES la misma linea que el
  ancla. Degenerado: si se empalma, el chequeo se reporta no-ejercitado en vez
  de fallado, que es el lado seguro, pero significa que nunca puede dar rojo.
- `sotFS-theta-trigger` — `[ransom] staged 8 documents`, evento unico.
- `sotNet-b-4-sendto` — `[udp-send] spawned`. Ese fixture emite UNA linea en
  toda su vida, y es el que ya se sabia que no arranca a veces (§9v).

### Como repetirlo

```
SMOKE_KEEP_LOG=1 just smoke              # conserva el log y dice donde
python3 tools/smoke-anchor-sweep.py <log>.norm
```

Contra el NORMALIZADO, que es contra el que la suite evalua. La herramienta
tiene piso: si lee menos de 20 chequeos se declara rota ella misma en vez de
informar que la suite encogio.

## 9ab — Reclaim actualizado; wait4 entregaba cada salida dos veces

Re-medido el 2026-09-05 en Fedora 44/WSL2 con KVM. La primera corrida de
`tools/ls-churn-oom-gate.sh` termino 50 forks y mostro **50 WAKEUP + 50 reaps
inmediatos** de esos mismos hijos. El `proc_id` correcto no evitaba duplicar
la entrega: `lucas_sys_exit_group` despertaba al padre antes de que
`orch_fault_loop` insertara el zombie, y la insercion posterior dejaba otra
salida disponible para el siguiente `wait4`.

Ahora el loop registra primero la salida. Despertar al padre consume esa
entrada, igual que el camino inmediato; si nadie espera, queda disponible
para una espera posterior. Una notificacion repetida sin estado pendiente
no despierta otra vez al padre. El anuncio a procd del camino bloqueado usa
el PID de procd del hijo, no su `proc_id` ni su display PID.

La corrida final tiene **50 forks, 50 WAKEUP, 0 reaps inmediatos duplicados**.
El check (e) del gate compara el multiconjunto de identidades creadas con las
entregadas, y rechaza entregas sin identidad. `just test-wait4-reap` ejecuta
las funciones C reales de cola/despertar con transporte seL4 simulado: espera
bloqueada y exacta, espera tardia, salida forzada, reutilizacion de slot,
notificacion repetida y rechazo de un waiter que no es el padre.

Esto cierra la doble entrega reproducida. **La primera sonda posterior aún
reprodujo el tell del primer comando SSH** (registro histórico; la corrección
de ownership posterior se resume en §9ae). La sonda terminó correctamente: shell
`15448`, hijos `15450`/`15451`, estados de salida `7`/`9`, con los anuncios
de reap correspondientes en procd. Pero el primer wait4 inmediato tambien
recogio `reaped_display=15447` con `caller_display=15448`: un zombie anterior
al shell, no el mismo proceso. Los zombies con padre desconocido todavia
tenían el fallback de ownership legado. Ese residuo motivó el siguiente fix.

Crudo local: `evidence/maintenance-ssh/serial.log`,
SHA-256 `54c563e8e2efeff910f33f5b803f7d2fd2e4c2492b69a813ce00662df4eac188`.
Cliente: `evidence/maintenance-ssh/client.log` (ambos ignorados por Git).

La primera actualizacion tambien descubrio que el gate podia terminar por
el **eco del comando**: mandaba `echo LS_CHURN_DONE` y buscaba ese mismo texto
en el serial. Ahora el invitado ensambla la marca al terminar las 50 vueltas;
falta de finalizacion, muestras insuficientes y salidas no nulas fallan.
`just test-ls-churn-workload` ejecuta el comando enviado para comprobar esas
50 llamadas y prueba el check de identidades con entregas duplicadas o ausentes.

El reporte actualizado, su cadena con `revoke pid=` y el hash del crudo estan
en `docs/evidence/reap-resource-single-operation.md`: **4 paginas copiadas por
fork, reused=13, 711 munmaps, 50 destroy/revoke y residual-critical=0**. No
confundir las 4 páginas copiadas con la ventana virtual: ésta todavía crecía en
esa primera corrida; la medición posterior de §9ae valida su recorte.

## 9ac — Observaciones por proceso y contador del operador

`fork` y `vfork` copiaban `pledge_observed` y `canary_read_count` con el estado
del padre. Ahora ambos empiezan en cero en el hijo; la politica pledge y la
sesion se heredan. El censo se conserva a traves de exec porque sigue siendo
el mismo proceso, y publica `proc_id` al salir. No es un agregado del arbol
de procesos, ni prueba por si solo una mascara segura para toda la sesion.

En el log canary, `count` ahora es una secuencia del arranque mantenida por
el operador; `process_count` conserva el conteo propio del proceso, que es
lo que consumen status e IOC. `proc_id` distingue las sucesivas vidas del
mismo slot. Medido en la corrida final: **103 lecturas, count=1..103 sin
huecos; 51 procesos con process_count empezando en 1**. Los 50 censos de los
hijos `ls` dieron `observed=0x1363`. Esto valida el camino fork; no se hizo
una medicion independiente de vfork en vivo en esta tanda.

Los contadores siguen contando lecturas, no archivos distintos: las
reaperturas de libc no se convirtieron en un score de riesgo.

## 9ad — Serial sin tag: cobertura ampliada, sin afirmar cierre del 4.5%

El normalizador ahora reconoce intrusos con `sotos> ` y `|guest:N| `, y los
tags reales con theta/beta que antes ni siquiera reconocia como registros.
Puede reubicar un `[` en la forma observada `sector[ 0` si hay una unica
cabeza `tag] ` cercana y una unica pareja posible. Preserva los bytes de
contenido, incluso los que no son UTF-8. Una cabeza sin donante o con varias
parejas posibles queda sin reparar; la version anterior inventaba su `[`.

La conservacion de bytes **no prueba atribucion**: la union de prefijo y
continuacion sigue siendo heuristica. Los intrusos arbitrarios como `=0x1`,
las parejas ambiguas y las continuaciones ausentes no se pueden reconstruir
de forma general sin informacion adicional del emisor. El 4.5% del estudio
original incluia continuaciones no encontradas; no se debe reinterpretar
como un porcentaje cuya recuperacion esta garantizada. Las 32 anclas y 4
precondiciones siguen expuestas a esos residuos. No se repitio aqui la
bateria de 12 arranques ni se midio un nuevo porcentaje de cobertura.

`just test-serial-normalize` cubre 11 casos, incluidos negativos ambiguos y
conservación de bytes. La versión posterior del smoke usa evidencia cruda para
positivos; una precondición ausente o un resultado sólo reconstruido devuelve
INCONCLUSIVE y ya no permite PASS global. `just test-serial-positive` tiene 13
casos, incluida una unión que fabrica `ALL PASS`. Un emisor invitado todavía
puede imprimir un marcador crudo: este cambio no autentica su origen.

## 9ae — Cierre de mantenimiento y límites restantes, 2026-09-05

El detalle reproducible y los hashes están en
[maintenance-closure-2026-09-05.md](evidence/maintenance-closure-2026-09-05.md).

- `wait4` exige identidad estable del padre, rechaza bootstrap/ajenos y sólo
  espera los hijos seleccionados. El PID visible del zombie sobrevive al
  descarte de su ranura de ejecución y de la cola de wait; la caché de procd
  comprueba la encarnación antes de usarlo.
- Reclaim renovado: 50 forks, 50 WAKEUP, cero extras, 4 páginas copiadas y
  ventana de **32 páginas en las 50 muestras**, 711 munmaps, reused=13,
  residual-critical=0. Canary 1..103, 51 contadores locales desde 1 y 50 censos
  de hijo `0x1363`.
- Virtio-blk consume used ring y bloquea la cola después de timeout. Corrige
  una carrera y evita reutilizar DMA pendiente; no demuestra la causa exacta
  del timeout histórico ni implementa recuperación de la cola deshabilitada.
- Fixtures: 24/24 comandos en un arranque operador, doce por fixture; los
  errores de spawn/socket/sendto ahora son explícitos. No equivale a repetir
  doce arranques FULL ni a eliminar estadísticamente el fallo histórico 1/12.
- Demo SSH: espera preparación real y comprueba tokens de escritura/lectura
  posterior/finalización que no están completos en el comando enviado. La
  evidencia del cliente y la correlación de sesión del operador tienen
  veredictos separados. El combo de viaje se documenta en la nota enlazada.
- Los dos borradores del paper ahora apuntan a una fuente reconciliada. Origin
  se consultó: 118 tags locales y uno remoto; no se publicó ninguno.

Permanecen abiertos framing/atribución y recuperación general del 4,5%, la
causa histórica del timeout, la repetición bajo carga FULL y la selección de
tags a publicar. Wait por grupos y una medición guest independiente de vfork
no forman parte de las propiedades demostradas aquí.

## Reproducing

```
just tidy          # this document vs the tree · fails on new gaps AND stale entries
```
