#!/usr/bin/env python3
"""sotKernel · executable spec of untyped / retype / caps / arena-epoch / kill-reap (F0).

This is the ORACLE for the C implementation (F2): same operations, same invariants, and a
canonical state dump to diff against the C after every step.  It is a model, not a proof: it
says what the kernel must do and lets a fuzzer look for a state where it does not.

Invariants (roadmap Apendice A):
  I1  a_base <= a_mark <= a_end for every arena
  I2  every object lives in [a_base, a_mark), does not overlap another, has a valid header
  I3  no raw pointers between arenas: objects and caps hold handles (arena, offset, epoch)
  I4  no intrusive list crosses arenas: a sleeper list of arena A holds only threads of A
  I5  a cap is valid iff cap.epoch == arena.epoch (and its arena is LIVE)
  I6  IPI handlers take no BKL and allocate nothing; kill never waits; reap needs every ack
  Z   zero-on-retype: a freshly retyped object's pages are all clean

Every invariant has TEETH: `Model(mutation=...)` reconstructs a specific bug and the tests
REQUIRE the fuzzer to catch it (an invariant that never fires is not evidence of anything).
"""
import random
from dataclasses import dataclass, field

PAGE = 4096
A_LIVE, A_DYING, A_FREE = "LIVE", "DYING", "FREE"
OBJ_TYPES = {"frame": 1, "cnode": 1, "tcb": 1, "endpoint": 1, "portal": 1, "notification": 1, "vspace": 1}

MUTATIONS = (
    "kill_no_epoch",        # arena_kill forgets to bump the epoch                     -> I5
    "retype_past_end",      # retype ignores a_end                                     -> I1/I2
    "retype_overlap",       # retype does not advance the watermark                    -> I2
    "reap_ignores_acks",    # arena_reap frees before every CPU acked                  -> I6
    "kill_waits",           # arena_kill spins for the acks (the deadlock in the doc)  -> I6
    "ipi_takes_bkl",        # the shootdown handler takes the BKL                      -> I6
    "sleeper_cross_arena",  # a blocked thread is queued in the ENDPOINT's arena       -> I4
    "sched_no_epoch",       # schedule() does not validate the epoch                   -> I5
    "retype_no_zero",       # retype hands out dirty pages                             -> Z
    "revoke_leaves_child",  # revoke misses a derived cap                              -> I5/cdt
)


@dataclass(frozen=True)
class Handle:
    arena: int
    offset: int
    epoch: int


@dataclass
class Obj:
    typ: str
    offset: int
    size: int
    fresh: bool = True                      # not yet written since retype
    blocked_on: Handle | None = None        # tcb only


@dataclass
class Cap:
    cid: int
    handle: Handle
    rights: int
    parent: int | None = None


@dataclass
class Arena:
    aid: int
    base: int
    end: int
    mark: int
    epoch: int = 1
    state: str = A_LIVE
    cpus: frozenset = frozenset()           # CPUs frozen at kill (they may hold stale state)
    acks: frozenset = frozenset()
    objects: dict = field(default_factory=dict)      # offset -> Obj
    sleepers: list = field(default_factory=list)     # handles of threads of THIS arena
    pages: dict = field(default_factory=dict)        # page index -> "D" | "Z"


class Model:
    """Kernel state + operations.  Operations return a trace (touched categories) so I6 is checkable."""

    def __init__(self, ncpu=2, mem_pages=64, mutation=None):
        assert mutation is None or mutation in MUTATIONS
        self.mut = mutation
        self.ncpu = ncpu
        self.mem_pages = mem_pages
        self.next_free = 0                   # untyped watermark (pages)
        self.arenas: dict[int, Arena] = {}
        self.caps: dict[int, Cap] = {}
        self.next_cid = 1
        self.mbox = {c: [] for c in range(ncpu)}   # per-CPU shootdown mailbox
        self.runq: list[Handle] = []
        self.bkl_owner = None
        self.traces: list[tuple[str, frozenset]] = []

    # ---------------------------------------------------------------- helpers
    def _trace(self, op, touched):
        self.traces.append((op, frozenset(touched)))

    def _obj(self, h: Handle):
        a = self.arenas.get(h.arena)
        return None if a is None else a.objects.get(h.offset)

    def lookup(self, cid):
        """I5: a cap resolves iff epoch matches and the arena is live and the object exists."""
        c = self.caps.get(cid)
        if c is None:
            return None
        a = self.arenas.get(c.handle.arena)
        if a is None or a.state != A_LIVE or c.handle.epoch != a.epoch:
            return None
        return a.objects.get(c.handle.offset)

    # ------------------------------------------------------------- operations
    def arena_create(self, npages):
        if npages <= 0 or npages > self.mem_pages:
            return None
        # reuse a FREE arena of the same size first (the memory is dirty: zero-on-retype's job)
        for a in self.arenas.values():
            if a.state == A_FREE and (a.end - a.base) == npages * PAGE:
                a.state, a.mark, a.objects, a.sleepers = A_LIVE, a.base, {}, []
                a.cpus, a.acks = frozenset(), frozenset()
                self._trace("arena_create", {"bkl", "arena"})
                return a.aid
        if self.next_free + npages > self.mem_pages:      # only a NEW arena needs fresh memory
            return None
        aid = len(self.arenas) + 1
        base = self.next_free * PAGE
        self.next_free += npages
        self.arenas[aid] = Arena(aid, base, base + npages * PAGE, base,
                                 pages={p: "D" for p in range(base // PAGE, base // PAGE + npages)})
        self._trace("arena_create", {"bkl", "arena"})
        return aid

    def retype(self, aid, typ, npages):
        a = self.arenas.get(aid)
        if a is None or a.state != A_LIVE or typ not in OBJ_TYPES or npages <= 0:
            return None
        size = npages * PAGE
        if self.mut != "retype_past_end" and a.mark + size > a.end:
            return None
        off = a.mark
        for p in range(off // PAGE, off // PAGE + npages):
            if self.mut != "retype_no_zero":
                a.pages[p] = "Z"
        a.objects[off] = Obj(typ, off, size)
        if self.mut != "retype_overlap":
            a.mark += size
        cid = self.next_cid
        self.next_cid += 1
        self.caps[cid] = Cap(cid, Handle(aid, off, a.epoch), rights=0b111)
        self._trace("retype", {"bkl", "arena"})
        return cid

    def derive(self, cid, rights):
        p = self.caps.get(cid)
        if p is None or self.lookup(cid) is None:
            return None
        new = self.next_cid
        self.next_cid += 1
        self.caps[new] = Cap(new, p.handle, p.rights & rights, parent=cid)
        self._trace("derive", {"bkl", "arena"})
        return new

    def revoke(self, cid):
        """Fine-grained revoke inside an arena: delete every cap derived from cid."""
        if cid not in self.caps:
            return
        kids = [c for c in self.caps.values() if c.parent == cid]
        if self.mut == "revoke_leaves_child" and kids:
            kids = kids[1:]
        for k in kids:
            self.revoke(k.cid)
            self.caps.pop(k.cid, None)
        self._trace("revoke", {"bkl", "arena"})

    def delete(self, cid):
        """Remove ONE cap.  Its children are not revoked: they hang from its parent now (roots if it had none), so a later
        revoke of an ancestor still reaches them."""
        c = self.caps.get(cid)
        if c is None:
            return
        for k in self.caps.values():
            if k.parent == cid:
                k.parent = c.parent
        del self.caps[cid]
        self._trace("delete", {"bkl", "arena"})

    def touch(self, cid):
        o = self.lookup(cid)
        if o is not None:
            o.fresh = False
            a = self.arenas[self.caps[cid].handle.arena]
            for p in range(o.offset // PAGE, (o.offset + o.size) // PAGE):
                a.pages[p] = "D"

    def sleep_on(self, thread_cid, endpoint_cid):
        """A thread blocks on an endpoint.  It is queued in ITS OWN arena (I4)."""
        t, e = self.lookup(thread_cid), self.lookup(endpoint_cid)
        if t is None or e is None or t.typ != "tcb" or e.typ != "endpoint" or t.blocked_on:
            return
        th, eh = self.caps[thread_cid].handle, self.caps[endpoint_cid].handle
        t.blocked_on = eh
        home = eh.arena if self.mut == "sleeper_cross_arena" else th.arena
        self.arenas[home].sleepers.append(th)
        self._trace("sleep_on", {"bkl", "arena"})

    def wake_all(self, aid):
        """Dequeue validates the epoch: a stale entry is dropped, never resumed (I4/I5)."""
        a = self.arenas[aid]
        keep = []
        for h in a.sleepers:
            ha = self.arenas.get(h.arena)
            if ha is not None and ha.state == A_LIVE and ha.epoch == h.epoch:
                o = self._obj(h)
                if o is not None:
                    o.blocked_on = None
                    self.runq.append(h)
        a.sleepers = keep
        self._trace("wake_all", {"bkl", "arena"})

    def enter_kernel(self, cpu, aid):
        """A CPU runs a thread of `aid`: it may now hold stale translations for it."""
        a = self.arenas.get(aid)
        if a is not None and a.state == A_LIVE:
            a.cpus = a.cpus | {cpu}
        self._trace("enter_kernel", {"bkl", "percpu"})

    def schedule(self):
        while self.runq:
            h = self.runq.pop(0)
            a = self.arenas.get(h.arena)
            if self.mut == "sched_no_epoch":
                return h
            if a is not None and a.state == A_LIVE and a.epoch == h.epoch:
                return h
        return None

    def arena_kill(self, aid):
        a = self.arenas.get(aid)
        if a is None or a.state != A_LIVE:
            return
        touched = {"bkl", "arena"}
        if self.mut != "kill_no_epoch":
            a.epoch += 1
        a.state = A_DYING
        a.acks = frozenset()
        for c in sorted(a.cpus):             # publish; do NOT wait (rule I6)
            self.mbox[c].append(aid)
            touched.add("mbox")
        if self.mut == "kill_waits":
            touched.add("wait")
        self._trace("arena_kill", touched)

    def ipi_handler(self, cpu):
        """Runs WITHOUT the BKL, allocates nothing, touches per-CPU state and one atomic ack."""
        touched = {"percpu"}
        if self.mut == "ipi_takes_bkl":
            touched.add("bkl")
        while self.mbox[cpu]:
            aid = self.mbox[cpu].pop(0)
            a = self.arenas[aid]
            a.acks = a.acks | {cpu}
            touched.add("ack")
        self._trace("ipi_handler", touched)

    def arena_reap(self, aid):
        a = self.arenas.get(aid)
        if a is None or a.state != A_DYING:
            return
        if self.mut != "reap_ignores_acks" and a.acks != a.cpus:
            self._trace("arena_reap", {"bkl", "arena"})
            return                           # missing acks: retry later
        a.state, a.mark = A_FREE, a.base     # zero-on-retype: memory is NOT scrubbed here
        a.objects, a.sleepers = {}, []
        # every cap into the dead arena is stale (the epoch moved) and can never resolve again: give its
        # slot back, or a create/kill loop fills the table (found by the SMP stress test)
        for cid in [i for i, c in self.caps.items() if c.handle.arena == aid]:
            del self.caps[cid]
        self._trace("arena_reap", {"bkl", "arena"})

    # --------------------------------------------------------- canonical dump
    def dump(self):
        """Deterministic state, for diffing against the C implementation after every step."""
        return {
            "arenas": {i: (a.base, a.mark, a.end, a.epoch, a.state, sorted(a.cpus), sorted(a.acks),
                           sorted((o.offset, o.typ, o.size) for o in a.objects.values()),
                           sorted((h.arena, h.offset, h.epoch) for h in a.sleepers))
                       for i, a in sorted(self.arenas.items())},
            "caps": {i: (c.handle.arena, c.handle.offset, c.handle.epoch, c.rights, c.parent)
                     for i, c in sorted(self.caps.items())},
            "mbox": {c: list(v) for c, v in self.mbox.items()},
        }


# --------------------------------------------------------------- canonical text
def _h(h):
    return "-" if h is None else f"{h.arena}.{h.offset}.{h.epoch}"


def render(m: "Model"):
    """The canonical one-line state, byte-identical to core/test_harness.c's dump()."""
    parts = []
    for aid, a in sorted(m.arenas.items()):
        pages = "".join(a.pages[p] for p in range(a.base // PAGE, a.end // PAGE))
        objs = ",".join(f"{o.offset}.{o.typ}.{o.size}.{int(o.fresh)}.{_h(o.blocked_on)}"
                        for o in sorted(a.objects.values(), key=lambda o: o.offset))
        slp = ",".join(_h(h) for h in sorted(a.sleepers, key=lambda h: (h.arena, h.offset, h.epoch)))
        cpus = sum(1 << c for c in a.cpus)
        acks = sum(1 << c for c in a.acks)
        parts.append(f"a{aid}:{a.base}:{a.mark}:{a.end}:{a.epoch}:{a.state}:{cpus}:{acks}:{pages}:{objs}:{slp}")
    caps = " ".join(f"c{i}:{_h(c.handle)}:{c.rights}:{c.parent or 0}" for i, c in sorted(m.caps.items()))
    mbox = " ".join(f"m{c}:" + ",".join(str(x) for x in v) for c, v in sorted(m.mbox.items()))
    runq = ",".join(_h(h) for h in m.runq)
    return " ".join(parts) + " | " + caps + " | " + mbox + " | " + runq


# ------------------------------------------------------------------ invariants
def check(m: Model):
    """Return a list of violated invariants (empty = state is consistent)."""
    bad = []
    for a in m.arenas.values():
        if not (a.base <= a.mark <= a.end):
            bad.append(f"I1 arena {a.aid}: base<=mark<=end broken ({a.base},{a.mark},{a.end})")
        spans = sorted((o.offset, o.offset + o.size, o.typ) for o in a.objects.values())
        for s, e, t in spans:
            if not (a.base <= s and e <= a.mark) or t not in OBJ_TYPES:
                bad.append(f"I2 arena {a.aid}: object [{s},{e}) outside [base,mark) or bad header")
        for (s1, e1, _), (s2, e2, _) in zip(spans, spans[1:]):
            if s2 < e1:
                bad.append(f"I2 arena {a.aid}: objects overlap [{s1},{e1}) [{s2},{e2})")
        for h in a.sleepers:                                           # I4
            if h.arena != a.aid:
                bad.append(f"I4 arena {a.aid} queues a thread of arena {h.arena}")
        for o in a.objects.values():                                   # Z
            if o.fresh and any(a.pages.get(p) != "Z" for p in range(o.offset // PAGE, (o.offset + o.size) // PAGE)):
                bad.append(f"Z arena {a.aid}: fresh object @{o.offset} has dirty pages")
        if a.state == A_FREE and a.acks != a.cpus:                     # I6 reap needs every ack
            bad.append(f"I6 arena {a.aid}: FREE with missing acks {sorted(a.cpus - a.acks)}")
    for cid, c in m.caps.items():                                      # I5
        a = m.arenas[c.handle.arena]
        resolves = m.lookup(cid) is not None
        if resolves and (a.state != A_LIVE or c.handle.epoch != a.epoch):
            bad.append(f"I5 cap {cid} resolves into arena {a.aid} (state {a.state}, epoch {a.epoch} vs {c.handle.epoch})")
        if a.state != A_LIVE and c.handle.epoch == a.epoch and a.state == A_DYING:
            bad.append(f"I5 cap {cid}: arena {a.aid} is DYING but its epoch was not advanced")
        if c.parent is not None and c.parent not in m.caps:
            bad.append(f"cdt cap {cid}: parent {c.parent} was revoked but the child survives")
        if c.parent is not None and c.parent in m.caps and (c.rights & ~m.caps[c.parent].rights):
            bad.append(f"cdt cap {cid}: rights exceed its parent's")
    for op, touched in m.traces:                                       # I6 (trace based)
        if op == "ipi_handler" and touched - {"percpu", "ack"}:
            bad.append(f"I6 ipi_handler touched {sorted(touched - {'percpu', 'ack'})} (no BKL, no alloc)")
        if op == "arena_kill" and "wait" in touched:
            bad.append("I6 arena_kill waited for acks (deadlock with a BKL spinner)")
    m.traces.clear()
    return bad


def check_schedule(m: Model, h):
    """The scheduler must never resume a thread of a dead arena."""
    if h is None:
        return []
    a = m.arenas.get(h.arena)
    if a is None or a.state != A_LIVE or a.epoch != h.epoch:
        return [f"I5 schedule() resumed a thread of arena {h.arena} (state {a.state if a else '?'})"]
    return []


# ---------------------------------------------------------------------- fuzzer
def fuzz(seed, steps=400, mutation=None, ncpu=2):
    """Random operation sequences; returns (violations, log) at the first inconsistent state."""
    rng = random.Random(seed)
    m = Model(ncpu=ncpu, mutation=mutation)
    log = []
    for _ in range(steps):
        r = rng.random()
        aids = list(m.arenas)
        cids = list(m.caps)
        if r < 0.10 or not aids:
            op = ("arena_create", rng.randint(1, 8)); m.arena_create(op[1])
        elif r < 0.35 and aids:
            op = ("retype", rng.choice(aids), rng.choice(list(OBJ_TYPES)), rng.randint(1, 3))
            m.retype(*op[1:])
        elif r < 0.42 and cids:
            op = ("derive", rng.choice(cids), rng.randint(0, 7)); m.derive(*op[1:])
        elif r < 0.46 and cids:
            op = ("revoke", rng.choice(cids)); m.revoke(op[1])
        elif r < 0.49 and cids:
            op = ("delete", rng.choice(cids)); m.delete(op[1])
        elif r < 0.52 and cids:
            op = ("touch", rng.choice(cids)); m.touch(op[1])
        elif r < 0.60 and len(cids) > 1:
            op = ("sleep_on", rng.choice(cids), rng.choice(cids)); m.sleep_on(*op[1:])
        elif r < 0.64 and aids:
            op = ("wake_all", rng.choice(aids)); m.wake_all(op[1])
        elif r < 0.74 and aids:
            op = ("enter_kernel", rng.randrange(ncpu), rng.choice(aids)); m.enter_kernel(*op[1:])
        elif r < 0.82 and aids:
            op = ("arena_kill", rng.choice(aids)); m.arena_kill(op[1])
        elif r < 0.90:
            op = ("ipi_handler", rng.randrange(ncpu)); m.ipi_handler(op[1])
        elif r < 0.95 and aids:
            op = ("arena_reap", rng.choice(aids)); m.arena_reap(op[1])
        else:
            op = ("schedule",); v = check_schedule(m, m.schedule())
            log.append(op)
            if v:
                return v, log
            continue
        log.append(op)
        v = check(m)
        if v:
            return v, log
    return [], log


if __name__ == "__main__":
    import sys
    bad_runs = 0
    for s in range(200):
        v, log = fuzz(s)
        if v:
            bad_runs += 1
            print(f"seed {s}: VIOLATION after {len(log)} ops: {v[0]}")
    print("spec fuzz:", "OK (200 seeds x 400 ops, no violation)" if not bad_runs else f"{bad_runs} seeds violated")
    sys.exit(1 if bad_runs else 0)
