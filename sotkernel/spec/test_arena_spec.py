#!/usr/bin/env python3
"""Tests for the executable spec.  Two halves, and the second is the one that matters:

  * the CORRECT model survives the fuzzer (no invariant fires);
  * every MUTATION (a reconstructed bug) is CAUGHT, by the invariant that was written for it.

A green fuzz run with invariants that cannot fire proves nothing, so a mutation that is not caught
fails this test just like a bug in the model would.
"""
import collections
import unittest
from arena_spec import MUTATIONS, Model, check, check_schedule, fuzz, A_FREE

EXPECT = {   # mutation -> invariant tag its report must start with (any of)
    "kill_no_epoch": ("I5",), "retype_past_end": ("I1", "I2"), "retype_overlap": ("I2",),
    "reap_ignores_acks": ("I6",), "kill_waits": ("I6",), "ipi_takes_bkl": ("I6",),
    "sleeper_cross_arena": ("I4",), "sched_no_epoch": ("I5",), "retype_no_zero": ("Z",),
    "revoke_leaves_child": ("cdt", "I5"),
}
SEEDS, STEPS = range(300), 400


class CorrectModel(unittest.TestCase):
    def test_fuzz_finds_nothing(self):
        for s in SEEDS:
            v, log = fuzz(s, STEPS)
            self.assertEqual(v, [], f"seed {s} after {len(log)} ops: {v}")

    def test_fuzz_actually_exercises_the_interesting_paths(self):
        """'No violation' is only evidence if the run reached kill -> ipi -> reap -> reuse."""
        ops = collections.Counter()
        reused = 0
        for s in SEEDS:
            _, log = fuzz(s, STEPS)
            ops.update(o[0] for o in log)
        for name in ("arena_kill", "ipi_handler", "arena_reap", "retype", "sleep_on", "schedule", "revoke"):
            self.assertGreater(ops[name], 200, f"the fuzzer barely runs {name}: {ops}")
        # a reaped arena must actually be reused (that is where zero-on-retype and epochs matter)
        for s in range(60):
            m = Model()
            a = m.arena_create(4); c = m.retype(a, "frame", 1); m.touch(c)
            m.enter_kernel(0, a); m.arena_kill(a); m.ipi_handler(0); m.arena_reap(a)
            self.assertEqual(m.arenas[a].state, A_FREE)
            b = m.arena_create(4)
            self.assertEqual(b, a, "a FREE arena of the same size should be reused")
            c2 = m.retype(b, "frame", 1)
            self.assertIsNone(m.lookup(c), "a cap into the previous life of the arena must not resolve (I5)")
            self.assertIsNotNone(m.lookup(c2))
            self.assertEqual(check(m), [])
            reused += 1
        self.assertEqual(reused, 60)

    def test_kill_does_not_wait_and_reap_needs_all_acks(self):
        m = Model(ncpu=3)
        a = m.arena_create(4)
        for c in (0, 1, 2):
            m.enter_kernel(c, a)
        m.arena_kill(a)                                   # returns at once: mailboxes hold the request
        self.assertEqual([len(m.mbox[c]) for c in range(3)], [1, 1, 1])
        m.ipi_handler(0); m.arena_reap(a)
        self.assertNotEqual(m.arenas[a].state, A_FREE, "reaped with 2 acks missing")
        m.ipi_handler(1); m.ipi_handler(2); m.arena_reap(a)
        self.assertEqual(m.arenas[a].state, A_FREE)
        self.assertEqual(check(m), [])

    def test_stale_thread_is_never_resumed(self):
        m = Model()
        a = m.arena_create(8)
        t = m.retype(a, "tcb", 1); e = m.retype(a, "endpoint", 1)
        m.sleep_on(t, e); m.arena_kill(a); m.wake_all(a)
        self.assertIsNone(m.schedule())


class Mutations(unittest.TestCase):
    def test_every_mutation_is_caught(self):
        assert set(EXPECT) == set(MUTATIONS), "a mutation without an expectation (or vice versa)"
        for mut in MUTATIONS:
            caught = None
            for s in SEEDS:
                v, _ = fuzz(s, STEPS, mutation=mut)
                if v:
                    caught = v[0]
                    break
            self.assertIsNotNone(caught, f"mutation {mut!r} was NOT caught: its invariant has no teeth")
            self.assertTrue(caught.startswith(EXPECT[mut]),
                            f"mutation {mut!r} was caught by the wrong invariant: {caught}")


class ReuseWhenTheWatermarkIsFull(unittest.TestCase):
    """Regression found by the first user of the object syscalls: with the untyped pool fully carved, a FREE arena of the
    same size must still be reusable (only a NEW arena needs fresh memory)."""

    def test_full_pool_still_reuses(self):
        m = Model(ncpu=1, mem_pages=8)
        a = m.arena_create(4)
        b = m.arena_create(4)
        self.assertIsNotNone(b)
        self.assertIsNone(m.arena_create(4), "the pool is full: a new arena cannot exist")
        m.arena_kill(a)
        m.ipi_handler(0)
        m.arena_reap(a)
        self.assertEqual(m.arena_create(4), a, "the freed arena is reused although the watermark is at the top")
        self.assertIsNone(m.arena_create(2), "a different size still needs fresh memory")


if __name__ == "__main__":
    unittest.main(verbosity=2)
