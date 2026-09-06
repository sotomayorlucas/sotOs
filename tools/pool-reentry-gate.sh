#!/usr/bin/env bash
# Exercise the production launch pool and nested demo dispatch under sanitizers.
# This host contract test does not claim a timed double-launch in a live guest.
# Guest follow-up: launch Doom twice while the first instance is loading and
# observe "[doom] box still live ... ignoring re-entrant request" without a
# spawn failure or overwritten live state.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

# Preserve the public gate's operator-QEMU exclusion.
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[pool-reentry-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[pool-reentry-gate] Ask the operator to exit it, then re-run."
    exit 3
fi

echo "=== pool re-entrancy guard gate (production host contract) ==="
if python3 tests/host/orch/run_tests.py \
    DemoCommandsTest.test_pool_ownership_exhaustion_and_reuse \
    DemoCommandsTest.test_nested_dispatch_while_validation_slots_are_busy; then
    echo "NOTE: timed guest double-launch remains a separate check."
    echo "=== POOL RE-ENTRANCY GUARD: PASS ==="
else
    echo "=== POOL RE-ENTRANCY GUARD: FAIL ==="
    exit 1
fi
