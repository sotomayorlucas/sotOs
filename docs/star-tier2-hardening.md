# STAR Tier-2 Hardening · Cap-Revoke Audit and Behavioral-Gate Decisions

**Status:** memo · pure docs · companion to PRs landing TIER1-MMAP-RO (Unit A)
and TIER1-REVOKE-GATES (Unit B).

**Date:** 2026-05-25

---

## 1. TL;DR

The post-L9 stub audit (`docs/lucas-stub-audit.md`, PR #77) flagged
"cap revoke on auto-promotion" as an open question and implied that the
missing primitive was a call to `seL4_CNode_Revoke()` on whatever
capabilities the sotbox holds for fs / net access.  Phase-1 exploration of
the LUCAS cap topology before authoring Tier-2 hardening showed the
opposite: **LUCAS holds zero revocable capability handles for fs or net** ·
everything goes through in-process function calls into VFS / sotnet, not
through endpoint IPC.  The single CSpace cap a sotbox owns is the badged
fault EP, and revoking the few orch-held caps (TCB, vspace, IPC frame)
would kill the sotbox outright rather than restrict it.  As a result this
batch's STAR Tier-1 hardening is **behavioral** (fd-table walk + syscall
deny-gates) plus exactly one cap-level surface (mmap rights · Unit A).
`seL4_CNode_Revoke` is the right primitive only after a future
architecture exposes direct sotbox-held EPs (virtio-blk, sotnet hot path).
Until then, the "cap revoke" framing is a misnomer for what is actually a
behavioral lockdown.

---

## 2. The cap topology truth

### 2.1 sotBox CSpace is essentially empty

The sotbox CNode is allocated with `CLIENT_CNODE_BITS = 4` (16 slots).
Of those 16 slots, **exactly one** is populated:

- Slot 0 · the seL4 null slot (always null by convention).
- Slot 1 (`CLIENT_FAULT_EP_SLOT`) · a copy of the badged fault EP.
- Slots 2-15 · all null.

See `src/lucas/client_setup.c`:

- Line 52 · `vka_cnode_mint(&badged_path, &shared_ep_path, seL4_AllRights, badge)`
  mints the badged copy in orch's CSpace.
- Lines 91-98 · `seL4_CNode_Copy(... CLIENT_FAULT_EP_SLOT ... seL4_AllRights)`
  copies that badged cap into the client CNode at slot 1.

The fault EP is the kernel-side channel used to deliver page-fault and
syscall-fault IPCs to orch.  Revoking it would only sever the fault path
and prevent orch from observing further fault events from the sotbox · it
would not "revoke" any client-visible privilege, because the client never
invokes the cap directly (the kernel does, on fault).

### 2.2 Orch-held caps are existence-critical

Beyond the badged EP, the per-sotbox capability state lives entirely in
**orch's** CSpace and consists of:

- `client_tcb` · the TCB cap for the sotbox thread.
- `client_vspace` (top-level page-directory cap).
- `client_ipc_buffer_frame` · the 4 KiB frame holding the IPC buffer.

See `src/lucas/client_setup.c`:

- Lines 114-117 · `vka_alloc_frame` for the IPC buffer.
- Lines 127-130 · `vka_alloc_tcb` for the TCB.

Calling `seL4_CNode_Revoke` on any of these caps would delete the
underlying object (or its mappings) and **kill the sotbox** rather than
restrict it.  They are not "permissions" in the user-visible sense; they
are the substrate of the process itself.

### 2.3 LUCAS holds zero "resource caps"

LUCAS does not own per-resource caps (virtio-blk EP, sotnet sender EP,
filesystem mount cap, etc).  Every "syscall" inside LUCAS is satisfied by
a direct in-process function call dispatched through the LUCAS syscall
table.  Two representative examples:

- **Net:** `src/lucas/handlers_net.c:353` · `sotnet_send_udp(...)` is a
  direct call into the in-process sotnet module.  No EP invocation, no
  cap, nothing to revoke.

- **Fs:** `src/lucas/handlers_fs.c:177-179` · `e->mount->ops->write(...)`
  is a function-pointer dispatch through the VFS mount table.  The
  backend (`backends_static.c`, `backends_sotfs.c`) runs in the same
  address space.  No cap involved.

### 2.4 Codebase-wide grep

```
$ grep -rn 'seL4_CNode_Revoke\|vka_cnode_revoke\|sel4utils_revoke' src/
src/sto/registry.c:208:    /* TODO(lucas): real implementation also calls seL4_CNode_Revoke on
```

**One match · a TODO comment.**  No production code path invokes
`seL4_CNode_Revoke`.  That is consistent with §2.1-§2.3: there is nothing
in the current architecture for `seL4_CNode_Revoke` to act on.

---

## 3. The ONE true cap-level surface

The only place in current LUCAS where a real `seL4_CapRights_t` value
flows into a kernel API is the mmap path, in
`src/lucas/handlers_mem.c:147-150`:

```c
seL4_CapRights_t rights = seL4_ReadWrite;
if ((prot & LX_PROT_WRITE) == 0) {
    rights = seL4_CanRead;
}
```

These `rights` are then passed into `vspace_reserve_range_at(...)` (the
sel4utils vspace reservation) and ultimately into the underlying
`seL4_X86_Page_Map` call when the file content is paged in.  The rights
become part of the page-table entries installed in the **client's**
vspace · the seL4 kernel enforces them at MMU level on every memory
access by the sotbox.

This is the unique place where Tier-1 / Tier-2 hardening can lean on
**real seL4 cap rights** rather than handler-level checks.

**Unit A (TIER1-MMAP-RO)** hardens this exact surface: when the caller's
functor reports `is_ghost == true`, the rights are forced to
`seL4_CanRead` regardless of the `prot` flags requested by the client.
This makes the mapping read-only at MMU level; a write attempt by the
sotbox after promotion delivers a VM-fault to orch.  See Unit A's PR
(reference §9).

---

## 4. Behavioral hardening (Unit B · TIER1-REVOKE-GATES)

Because there is no cap to revoke, the behavioral form of "revoke" is to
**lock the fd table and deny new escalations** on Tier-1 promotion.  Unit
B implements the following:

### 4.1 fd-table walk on promotion

On the Tier-0 -> Tier-1 transition, orch walks `st->fds[]` and sets a new
flag `ghost_locked` on every entry whose kind admits write semantics:

- `LUCAS_FD_VFS` whose mount was opened with write access.
- `LUCAS_FD_PIPE_WRITE`.
- `LUCAS_FD_SOCKET`.

Read-only VFS fds, stdin pipes, and the like remain usable.

### 4.2 Write-side deny gates

- `lucas_sys_write` on a `ghost_locked` fd returns `-EACCES` instead of
  the previous Tier-1 behavior (synthetic success via
  `ghost_rollback_count` bump in `handlers_fs.c:153`).  The
  `ghost_rollback_count` field stays · it remains the count of
  pre-existing fds touched.
- `lucas_sys_open(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)` is denied at
  handler entry on Tier-1+.  Read-only opens are still allowed (so
  read-side phantom data continues to flow).
- `lucas_sys_socket` is denied on Tier-1+.
- `lucas_sys_connect` is denied on Tier-1+.

### 4.3 sendto compatibility

`lucas_sys_sendto` retains its silent-drop semantics (counted via
`g_ghost_drops_total` in `src/sotnet/sotnet.c:420-429`) for backward
compatibility with the existing sentinel rule that watches the drop
counter.  Adding an `-EACCES` here would break the
`star-tier1-demo` walkthrough; the silent-drop behavior is the demo's
visible "ghost" signal.

### 4.4 Counter: `cap_revoke_count`

Every denied operation in §4.2 bumps a new per-sotbox counter
`cap_revoke_count`.  The name preserves the audit's original term as a
nod to the framing in `docs/lucas-stub-audit.md`, even though no real
`seL4_CNode_Revoke` is invoked.  See §7 for full semantics.

---

## 5. Why no `seL4_CNode_Revoke` calls

Stated plainly: **because there is nothing to revoke at the seL4 layer**
in the current LUCAS architecture.  Per §2:

- The sotbox CNode has one cap (badged fault EP) whose revocation would
  break fault delivery without restricting the sotbox.
- Orch-held caps (TCB, vspace, IPC frame) are existence-critical;
  revoking them means SIGKILL-equivalent, not "Tier-1 restrict".
- LUCAS owns no per-resource EPs; all fs / net handling is in-process.

### Forward look

`seL4_CNode_Revoke` becomes the right primitive once a future iteration
introduces **direct sotbox-held EPs**:

- **Virtio-blk fast path:** orch mints a badged EP to the virtio-blk
  driver into the sotbox CNode for zero-copy disk I/O.  Tier-1 promotion
  would then revoke that EP at the kernel level.
- **Sotnet hot path:** similarly, a badged sotnet EP minted into the
  sotbox bypasses LUCAS for high-throughput UDP/TCP.  Tier-1 revokes the
  EP and traffic stops at kernel boundary, not at the LUCAS handler.

Until either path lands, behavioral gating is the correct primitive · it
fully covers the threat model because every privileged operation flows
through a LUCAS handler.

---

## 6. Tier-2 (Mirror Phantom) status

Tier-2 already routes read traffic to honey content and silences writes,
using the `is_shadow` functor predicate:

- **Reads -> honey:** `src/lucas/backends_static.c:415-442` swaps the
  active static-entries table to `honey_entries` and tracks per-sotbox
  `honey_read_count` for operator visibility.
- **Writes silenced:** `src/lucas/backends_sotfs.c:438-442` checks
  `caller->functor->is_shadow` and returns synthetic success
  (`return (int64_t)count;`) without mutating the sotFS graph.

**Tier-2 hardening (deferred to next iteration)** = the same pattern as
Unit B, but checking `is_shadow` instead of `is_ghost`:

- Lock the fd table on Tier-1 -> Tier-2 transition (already locked from
  Tier-0 -> Tier-1; the Tier-2 promotion can leave the lock in place).
- Apply the same `lucas_sys_open / socket / connect` deny-gates against
  `is_shadow`.
- Bump `cap_revoke_count` on shadow-denied ops · **same field**, used by
  both tiers · so operator dashboards show a single "escalation attempt"
  metric regardless of which tier denied.

This memo intentionally does not land Tier-2 deny-set code; it documents
the shape so the next batch can implement it without re-deriving the
design.

---

## 7. The `cap_revoke_count` counter semantics

### 7.1 What bumps it

`cap_revoke_count` increments on **every denied capability-style
operation** post-promotion:

- Write to a `ghost_locked` (or shadow-locked) fd.
- `open()` with any write-implying flag (`O_WRONLY`, `O_RDWR`, `O_CREAT`,
  `O_TRUNC`).
- `socket()` invocation on Tier-1+.
- `connect()` invocation on Tier-1+.
- (Tier-2 only) any of the above resolved against `is_shadow`.

`sendto` after Tier-1 is **excluded** from this counter; it still hits
the existing `g_ghost_drops_total` (see `src/sotnet/sotnet.c:420-429`)
to preserve the demo's drop-counter semantics.

### 7.2 Where it lives

- Field on `lucas_state_t` (the per-sotbox state struct in
  `src/lucas/state.h`, alongside `ghost_rollback_count` at line 138).
- Propagated by orch into `orch_status_entry_t` via the same path that
  already exposes `ghost_rollback_count` (`src/orch/main.c:329` and
  `:462`).
- Surfaced in sotshell / sotinfo next to `ghost_rollback_count`
  (`src/sotshell/main.c:200`).

### 7.3 Operational meaning

"How many times has the sotbox attempted to escalate after promotion?"

A low value (0-2) is normal noise · a confused workload retrying a
clobbered fd.  A rapidly climbing value indicates active probing of the
post-promotion deny surface, and is the right signal to escalate further
(see §8).

---

## 8. Forward work

In rough priority order:

1. **Tier-2 deny-set parity** · port Unit B's gates from `is_ghost` to
   `is_shadow` (see §6).  Low-risk; same control flow with one predicate
   swap.
2. **Sentinel rate rule on `cap_revoke_count`** · if the counter grows
   by more than N events within a configurable window, auto-escalate
   from Tier-1 to Tier-2.  This closes the loop between behavioral
   gating and the existing tiered-response machinery.
3. **`SENTINEL_EV_CAP_REVOKE` event** · emit a per-denial event into the
   sentinel-log feed so the operator dashboard renders individual
   denial events (today only the aggregate counter is visible).
4. **Real cap revoke when architecture warrants it** · once direct
   sotbox EPs land (virtio-blk fast path, sotnet hot path · see §5),
   wire `seL4_CNode_Revoke` into the promotion path for those specific
   caps.  This is contingent on architecture changes that are not in
   scope for STAR Tier-2.

---

## 9. References

### This batch's PRs

- **Unit A · TIER1-MMAP-RO** · forces `seL4_CanRead` on `is_ghost` mmap.
  (PR number TBD at memo time; see the PR description for the exact
  diff at `handlers_mem.c:147-150`.)
- **Unit B · TIER1-REVOKE-GATES** · fd-table walk + deny gates +
  `cap_revoke_count` counter.  (PR number TBD at memo time.)
- **Unit C · TIER2-HARDEN-MEMO** · this document.

### Background

- `docs/lucas-stub-audit.md` (PR #77) · post-L9 stub inventory; the
  origin of the "cap revoke on auto-promotion" framing this memo
  addresses.
- `docs/star-tier1-demo.md` (PR #89) · companion walkthrough of the
  Tier-0 -> Tier-1 promotion path.
- `docs/post-l9-python-boot.md` (PR #78) · empirical Python boot state
  that motivates the LUCAS-as-translator framing this memo presumes.

### Code citations

- `src/lucas/client_setup.c:52` · badged EP mint (`vka_cnode_mint`).
- `src/lucas/client_setup.c:91-98` · badged EP copy into client CNode
  slot 1.
- `src/lucas/client_setup.c:114-117` · client IPC buffer frame alloc.
- `src/lucas/client_setup.c:127-130` · client TCB alloc.
- `src/lucas/handlers_net.c:353` · `sotnet_send_udp` direct call (no
  EP).
- `src/lucas/handlers_fs.c:177-179` · `e->mount->ops->write` VFS
  dispatch (no EP).
- `src/lucas/handlers_fs.c:153-156` · existing `ghost_rollback_count`
  bump path (preserved by Unit B for pre-existing-fd writes).
- `src/lucas/handlers_mem.c:147-150` · the **one** real `seL4_CapRights_t`
  surface, hardened by Unit A.
- `src/lucas/backends_static.c:415-442` · Tier-2 read-to-honey path
  (`is_shadow` already wired).
- `src/lucas/backends_sotfs.c:438-442` · Tier-2 write-silence path
  (`is_shadow` already wired).
- `src/lucas/state.h:138` · existing `ghost_rollback_count` field; new
  `cap_revoke_count` lives alongside.
- `src/sotnet/sotnet.c:420-429` · `g_ghost_drops_total` counter (kept
  for `sendto` backward compat).
- `src/orch/main.c:329,462` · path that propagates per-sotbox counters
  into `orch_status_entry_t`.
- `src/sotshell/main.c:200` · sotshell display of `ghost_rollback_count`
  (template for the `cap_revoke_count` rendering).
- `src/sto/registry.c:208` · the lone `seL4_CNode_Revoke` TODO comment
  in the tree; documents the same forward-look outlined in §5.

---

*End of memo.*
