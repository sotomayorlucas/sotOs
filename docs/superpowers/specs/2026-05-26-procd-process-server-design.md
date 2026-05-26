# procd · Process Server (M2 + M3 + M4) — Design Spec

**Date:** 2026-05-26
**Status:** Approved, ready for implementation plan
**Authors:** Lucas Sotomayor, w/ Claude Opus 4.7 (brainstorming partner)

---

## 1 · Goal, scope, non-goals

### 1.1 Goal

Promote sotOs's ad-hoc process management — currently scattered between `orch`
(spawn/fork/execve/sotbox-table) and `lucas` (clone/threading/futex) — into a
documented, isolated process server (`procd`) that:

1. Owns the authoritative composition of every sotOs process (TCB +
   CSpace + VSpace + tier + functor + Linux process metadata).
2. Acts as the *gatekeeper* for every process-lifecycle mutation: spawn,
   fork, clone, execve, exit, wait, setsid/setpgid.
3. Integrates first-class with Sentinel: tier changes and functor
   rebinding flow through procd, not through ad-hoc flag pokes inside
   sotbox state.
4. Provides pthread/glibc-parity clone semantics, futex variants
   (REQUEUE / CMP_REQUEUE / WAKE_OP / BITSET / PRIVATE), `set_robust_list`,
   wait4/zombies, process groups, sessions.

### 1.2 Scope (this spec)

Three milestones from the multitasking roadmap (user-framed M0–M5):

| Milestone | What it covers |
|---|---|
| **M2 · process server** | `procd` ELF, proto, SHM proc table, migrate spawn/fork/execve from orch |
| **M3 · sentinel/tier policed** | procd as authoritative tier owner; functor binding table; sentinel→procd events |
| **M4-B · pthread/glibc parity** | Full `CLONE_*` matrix, futex variants, robust_list, wait4/zombies, process groups |

### 1.3 Non-goals (explicitly out · each gets its own spec later)

- **SMP / multi-core / multikernel partition.** Stays at `KernelMaxNumNodes=1`.
  The multikernel-vs-DragonFly debate gets its own spec.
- **MCS kernel.** Time-as-capability and tier↔budget mapping are deferred.
- **Copy-on-write fork.** procd keeps eager-copy semantics. COW needs a
  page-fault EP design and gets its own spec.
- **Real signal delivery.** `kill`, `sigaction` handlers, `sigprocmask`,
  `signalfd` deferred. Only `SIGCHLD` *as an event* in the procd ring is here
  (no actual signal handler invocation in clients).
- **Namespaces** (`CLONE_NEWUSER`/`NEWNS`/`NEWPID`/...): out.
- **ptrace**: out.
- **F_proc full implementation in LUCAS handlers.** The *binding* of
  `functor_proc` and its enumeration lives in procd; the actual lying behavior
  of `getpid`/`getppid`/`fork`/`execve` for Tier 2 in LUCAS handlers is a
  follow-up spec (touches 6 handler files).

---

## 2 · Context

### 2.1 What already exists (as of commit `d483b2a`)

- `src/orch/spawn.c` (556 LOC) · sotbox creation, sel4utils-based.
- `src/orch/fork.c` (360 LOC) · fork with eager vspace copy, shared fault EP +
  badging (L3b complete).
- `src/orch/execve.c` (425 LOC) · execve via re-init.
- `src/lucas/threading.c` (347 LOC) · `clone(CLONE_VM|CLONE_THREAD)` for
  pthread, per-thread IPC buffer at `THREAD_IPC_BASE + n*STRIDE`, futex
  WAIT/WAKE queue (16 waiters bounded).
- L11-δ ("multi-threaded Python") listed as done in killer-feature spec.
- HORIZON L9 ("Concurrency Story") explicitly deferred.

### 2.2 Why this matters

Today `orch` is monolithic: spawn, fork, execve, fault loop, sotguard pump, TPM,
sotbox table all in one binary. The result:

- No clean boundary between "process composition" and "fault servicing".
  When a new bit of policy (e.g. "Tier 2 fork must be phantom") needs to
  land, it leaks across 4 files.
- Tier mutation is racy in principle: `is_ghost` / `is_shadow` flags get
  flipped while syscalls are mid-flight; we've been lucky so far because
  there's effectively one CPU and no preemption inside orch's main loop.
- The functor (sotFS-ι formalized in sotFS-κ) lives implicitly in
  scattered handler branches, not as a first-class binding.

procd makes the composition explicit and policed. It is the structural
desbloquear for everything else in Fase 1–2 of the project roadmap
(multi-client honest scheduling, persistent commit log, multi-process audit).

### 2.3 Relationship to existing ADRs

- **ADR-007 (Path D · sibling spawn):** procd is spawned by root, not by
  orch. It is procd's sibling, not its child. This preserves the gatekeeper
  invariant: orch cannot revoke procd.
- **ADR-008 (NBSend over Call):** procd uses `seL4_Call` for mutations
  (synchronous semantics required) and `seL4_Signal` for events. NBSend not
  used in this protocol.

---

## 3 · Architecture

procd is a process spawned by **root** following Path D — same hierarchical
level as orch/sentinel/sotfs/sotnet, not a child of orch.

```
                 root (sotos)
                  │  Path D spawn
        ┌─────────┼───────────────────────────────────┐
        │         │         │             │           │
       orch     procd    sentinel       sotfs       sotnet
        │  ▲      │ ▲       │              │           │
        │  │      │ │       │              │           │
        │  │      │ └───────┘ (NTF + SHM ro: tier ev.) │
        │  │      │                                    │
        │  │      └── (NTF + SHM rw: proc table) ──────┘
        │  │                                          ▲
        │  └── seL4_Call (PROC_SPAWN/FORK/CLONE/...) ──┘
        │
        │  fault EP (clientes Linux)
        ▼
    sotbox{N}  ← cada uno tiene fake_pid, proc_t en SHM
```

### 3.1 Three communication channels

1. **orch/lucas → procd · `seL4_Call`** for mutations: `PROCD_OP_SPAWN`,
   `PROCD_OP_FORK`, `PROCD_OP_CLONE`, `PROCD_OP_EXEC`, `PROCD_OP_EXIT`,
   `PROCD_OP_WAIT`, `PROCD_OP_KILL`, `PROCD_OP_SETSID`, `PROCD_OP_SETPGID`,
   `PROCD_OP_SET_TLS`, `PROCD_OP_SET_TID_ADDR`, `PROCD_OP_SET_ROBUST`.
2. **procd → orch/lucas/sentinel · `seL4_Notification`** for events:
   `PROCD_EV_*` with cursor into the SHM event ring.
3. **procd ↔ everyone · SHM** (RW for procd, RO for readers): the proc
   table, the thread table, the event ring, the scratch/blob area.

### 3.2 What moves out of orch into procd

- `src/orch/sotbox_table.c` → procd-internal table backed by SHM.
- `src/orch/spawn.c` → procd handler for `OP_SPAWN`.
- `src/orch/fork.c` → procd handler for `OP_FORK`/`OP_CLONE`.
- `src/orch/execve.c` → procd handler for `OP_EXEC`.
- Tier/functor state currently in `lucas_state_t` flags (`is_ghost`,
  `is_shadow`) → `proc_t.tier`/`functor_*` in SHM, read via seqlock.

### 3.3 What stays in orch

- Fault loop (`orch_fault_loop`) · receives faults from sotboxes and
  dispatches to lucas handlers. orch reads tier from SHM, does not own it.
- sotguard event-bus pump.
- TPM driver glue.
- Audit-trail bridge thread (consume procd events, push into sentinel-log).

### 3.4 What changes in lucas

- Handlers for fork/clone/execve/wait4/exit/setsid/setpgid no longer touch
  local state · they `seL4_Call(procd_ep, ...)`.
- Tier-aware handlers read tier via seqlock from SHM, not from
  `lucas_state_t`. No IPC on the hot path.
- Futex queue stays in lucas/threading.c (semantics tied to client vspace);
  procd only manages thread lifecycle via `OP_THREAD_EXIT`.

---

## 4 · Process composition (`proc_t`)

### 4.1 ABI in `include/procd/proc.h`

```c
typedef enum {
    PROC_STATE_FREE       = 0,
    PROC_STATE_NASCENT    = 1,
    PROC_STATE_RUNNING    = 2,
    PROC_STATE_STOPPED    = 3,
    PROC_STATE_ZOMBIE     = 4,
    PROC_STATE_DEAD       = 5,
} proc_state_t;

typedef enum {
    PROC_TIER_0 = 0,
    PROC_TIER_1 = 1,
    PROC_TIER_2 = 2,
    PROC_TIER_3 = 3,
} proc_tier_t;

typedef struct {
    /* identidad */
    uint32_t      slot;
    uint32_t      fake_pid;
    uint32_t      real_pid;
    uint32_t      ppid;
    uint32_t      pgid;
    uint32_t      sid;

    /* estado */
    proc_state_t  state;
    proc_tier_t   tier;
    int32_t       exit_code;
    uint64_t      birth_tsc;

    /* composición seL4 */
    seL4_CPtr     tcb_root;
    seL4_CPtr     cspace_root;
    seL4_CPtr     vspace_root;
    seL4_CPtr     fault_ep_badged;
    seL4_CPtr     ipc_buffer;

    /* threads (CLONE_VM|CLONE_THREAD) */
    uint32_t      n_threads;
    uint32_t      thread_slot_base;

    /* functor binding (M3) */
    uint16_t      functor_fs;
    uint16_t      functor_net;
    uint16_t      functor_proc;
    uint16_t      _functor_pad;

    /* pledge */
    uint64_t      pledge_mask;

    /* audit cursor */
    uint64_t      audit_seq;

    /* seqlock */
    volatile uint64_t version;
} proc_t;

#define PROCD_MAX_PROCS    256
#define PROCD_MAX_THREADS  1024

typedef struct {
    uint32_t   tid;
    uint32_t   owner_slot;
    seL4_CPtr  tcb;
    uintptr_t  tls_base;
    uintptr_t  ipc_buffer_vaddr;
    uintptr_t  clear_tid_ptr;
    uintptr_t  robust_list_head;
    uint8_t    state;
    uint8_t    _pad[7];
    volatile uint64_t version;
} thread_t;
```

### 4.2 Writers / readers

- **procd**: único writer de todos los campos.
- **orch / lucas / sentinel / sotfs / sotnet**: readers (read-only mapping).
- Hot-path reads (tier, functor) usan seqlock — sin IPC.

### 4.3 Sizing

- `proc_t` ≈ 144 B → tabla 36 KiB.
- `thread_t` ≈ 64 B → tabla 64 KiB.
- Event ring (1024 entries × 16 B) → 16 KiB.
- Total SHM ≈ 116 KiB. Reservar región de **1 MiB** (incluye scratch para
  argv/envp/paths con bump allocator reseteado en reap).

---

## 5 · Proto + SHM layout

**Notation:** in prose and tables below, `OP_X` is shorthand for the fully
qualified enumerator `PROCD_OP_X` (canonical names declared in 5.1). Source
code must use the full `PROCD_OP_X` form.

### 5.1 `include/procd/proto.h`

```c
typedef enum {
    /* mutaciones (seL4_Call) */
    PROCD_OP_SPAWN        = 0x01,
    PROCD_OP_FORK         = 0x02,
    PROCD_OP_CLONE        = 0x03,
    PROCD_OP_EXEC         = 0x04,
    PROCD_OP_EXIT         = 0x05,
    PROCD_OP_THREAD_EXIT  = 0x06,
    PROCD_OP_WAIT         = 0x07,
    PROCD_OP_KILL         = 0x08,
    PROCD_OP_SETSID       = 0x09,
    PROCD_OP_SETPGID      = 0x0A,
    PROCD_OP_GETPGID      = 0x0B,
    PROCD_OP_SET_TLS      = 0x0C,
    PROCD_OP_SET_TID_ADDR = 0x0D,
    PROCD_OP_SET_ROBUST   = 0x0E,

    /* consultas */
    PROCD_OP_GETPID       = 0x20,
    PROCD_OP_GETPPID      = 0x21,
    PROCD_OP_LIST         = 0x22,

    /* sentinel-only (badge-gated) */
    PROCD_OP_SET_TIER     = 0x40,
    PROCD_OP_REBIND_FUNCTOR = 0x41,
    PROCD_OP_FREEZE       = 0x42,
    PROCD_OP_TERMINATE    = 0x43,
} procd_op_t;

typedef struct {
    procd_op_t op;
    uint32_t   caller_slot;
    union {
        struct {
            uint64_t elf_offset_in_cpio;
            uint32_t elf_size;
            uint32_t argv_count;
            uint64_t argv_blob_offset;
            uint32_t envp_count;
            uint64_t envp_blob_offset;
            uint64_t initial_pledge;
            proc_tier_t initial_tier;
            uint16_t initial_functor_fs;
            uint16_t initial_functor_net;
        } spawn;
        struct {
            uint64_t flags;
            uint64_t child_stack;
            uint64_t parent_tid_ptr;
            uint64_t child_tid_ptr;
            uint64_t tls;
        } clone;
        struct {
            int32_t  which;
            int32_t  options;
        } wait;
        /* ...una variante por op... */
    };
} procd_request_t;

typedef struct {
    int32_t   result;
    uint32_t  out_slot;
    uint64_t  out_extra;
} procd_reply_t;
```

### 5.2 SHM layout (1 MiB region)

```
+--------------------------------------------------+ offset 0
|  procd_shm_header_t (64 B)                       |
|    magic, version, table_ofs, table_n,           |
|    thread_ofs, thread_n, evring_ofs, evring_n    |
+--------------------------------------------------+ 64
|  proc_t[PROCD_MAX_PROCS=256]  (36 KiB)           |
+--------------------------------------------------+ 64 + 36 K
|  thread_t[PROCD_MAX_THREADS=1024]  (64 KiB)      |
+--------------------------------------------------+
|  procd_event_t ring  (1024 entries · 16 KiB)     |
|    head_seq (writer cursor) · 8 B · cacheline'd  |
|    tail_seq[] (per-reader cursors)               |
|    entries[]                                     |
+--------------------------------------------------+
|  scratch / blob area · bump-allocated            |
|    argv, envp, paths · reset on reap             |
+--------------------------------------------------+ 1 MiB total
```

### 5.3 Event ring

```c
typedef struct {
    uint64_t seq;
    uint32_t kind;
    uint32_t slot;
    uint32_t extra32;
    uint32_t _pad;
} procd_event_t;
```

### 5.4 Notification semantics

procd tiene **una NTF dedicada por consumidor** (seL4 NTF no broadcastea).
Suscriptores v1: `orch`, `lucas`, `sentinel`. Para publicar:

1. `*head_seq` atomic fetch_add(1) → reservar seq.
2. Escribir entry `entries[seq % N]`.
3. `seL4_Signal()` a cada NTF de suscriptor.
4. Cada suscriptor en su loop hace `seL4_Wait`, drena entries desde su
   `tail_seq` hasta `*head_seq`.

Si un suscriptor cae detrás más de `N/2` entries, **drop con
`PROCD_EV_RING_OVERFLOW` y `PROCD_EV_CONSUMER_LAG`**. No backpressure deadlock.

### 5.5 Tier-read fast path (sin IPC)

```c
static inline proc_tier_t proc_tier_read(proc_t *p) {
    for (;;) {
        uint64_t v1 = __atomic_load_n(&p->version, __ATOMIC_ACQUIRE);
        if (v1 & 1) { __builtin_ia32_pause(); continue; }
        proc_tier_t t = p->tier;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t v2 = __atomic_load_n(&p->version, __ATOMIC_RELAXED);
        if (v1 == v2) return t;
    }
}
```

### 5.6 Capacity delegation

- **procd**: RW a su región (mintada por root al spawnar).
- **orch / lucas / sentinel / sotfs / sotnet**: RO. Frame caps con rights = R.
- Suscriptores (orch/lucas/sentinel): NTF endpoint cap minted desde procd.

---

## 6 · Sentinel + functor integration (M3)

### 6.1 Tier promotion flow

```
1. lucas emite sentinel event vía sotguard event-bus (SG_FS_WRITE, slot=N).
2. sentinel evalúa regla; decide promote: slot=N → Tier 2.
3. sentinel hace seL4_Call(procd, OP_SET_TIER, slot=N, new_tier=2).
   · badge: solo "sentinel-cap" puede invocar OP_SET_TIER.
4. procd:
   a. proc_t[N].version |= 1     (odd · mutación en curso)
   b. proc_t[N].tier = 2
   c. proc_t[N].functor_* = default_for_tier[2]
   d. proc_t[N].version += 1     (par · válido)
   e. publica PROCD_EV_TIER_CHANGED en event ring
   f. seL4_Signal a cada suscriptor
5. procd reply: OK
6. Cada handler en lucas lee tier con seqlock antes de actuar.
   Aplicaciones del cambio:
     · sotfs ve functor_fs = SHADOW → escrituras silenciadas
     · sotnet ve functor_net = PHANTOM → connect redirige a phantom
     · lucas para setsockopt, etc.
```

**Por qué procd y no sentinel directo**: con procd como única fuente de
verdad, no podés tener "el sotbox cree Tier 0 pero sentinel sabe Tier 2".
Cualquier syscall en vuelo o ve tier viejo (completa con política vieja) o
ve tier nuevo. Sin estados intermedios.

### 6.2 Default functor binding por tier

```c
static const functor_binding_t default_for_tier[4] = {
    [PROC_TIER_0] = { .fs = FFS_IDENTITY, .net = FNET_IDENTITY,  .proc = FPROC_IDENTITY },
    [PROC_TIER_1] = { .fs = FFS_GHOST,    .net = FNET_IDENTITY,  .proc = FPROC_IDENTITY },
    [PROC_TIER_2] = { .fs = FFS_SHADOW,   .net = FNET_PHANTOM,   .proc = FPROC_PHANTOM_FORK },
    [PROC_TIER_3] = { .fs = FFS_REVOKED,  .net = FNET_REVOKED,   .proc = FPROC_REVOKED },
};
```

Sentinel puede pedir `OP_REBIND_FUNCTOR` para mutaciones específicas
(natural transformation η del killer-feature spec, expresada como bytes en SHM).

### 6.3 procd como policy gate

```c
int procd_handle_fork(procd_request_t *req) {
    proc_t *parent = &g_table[req->caller_slot];
    switch (parent->tier) {
        case PROC_TIER_0: return do_fork_real(parent);
        case PROC_TIER_1: return do_fork_real_inherit_tier(parent);
        case PROC_TIER_2: return do_fork_phantom(parent);
        case PROC_TIER_3: return -EPERM;
    }
}
```

Mismo gate para `OP_EXEC`, `OP_CLONE`, `OP_SPAWN`.

### 6.4 Sentinel→procd event table

| Sentinel event | Acción procd | Comentario |
|---|---|---|
| `SG_RULE_FIRED(slot, new_tier)` | `OP_SET_TIER` aplica nuevo tier | Camino normal |
| `SG_RICCI_ANOMALY(slot)` | `OP_SET_TIER` → 2 si actual=1 | Promoción geométrica |
| `SG_DNS_HIT(slot, honey_dom)` | `OP_REBIND_FUNCTOR` net=PHANTOM | Aislamiento ad-hoc |
| `SG_PCR_DRIFT(slot)` | `OP_TERMINATE` | Inconsistencia measured-boot |

### 6.5 Audit trail

Cada operación procd que cambia state emite un `PROCD_EV_*` en el event ring,
leído por orch via NTF y empujado al `sentinel-log` con timestamps.
Trazabilidad de "qué decidió quién y cuándo" en un solo lugar consultable
vía sotShell.

---

## 7 · CLONE_* matrix + futex (M4-B)

### 7.1 Flag matrix

| Flag | Linux meaning | Realización seL4 en procd |
|---|---|---|
| `CLONE_VM` | child comparte address space | child reusa `parent->vspace_root` |
| `CLONE_FS` | comparten umask/cwd/root | comparten `fs_struct` en SHM |
| `CLONE_FILES` | comparten fd table | comparten `fd_table` en SHM |
| `CLONE_SIGHAND` | comparten signal handlers | comparten `sighand` (stub) |
| `CLONE_THREAD` | mismo TGID | nuevo `thread_t`, no nuevo `proc_t` |
| `CLONE_SYSVSEM` | comparten sysv semaphores | `-ENOSYS` con log · fuera scope |
| `CLONE_SETTLS` | TLS pointer en arg `tls` | `seL4_TCB_SetTLSBase` |
| `CLONE_PARENT_SETTID` | escribir tid en `parent_tid_ptr` | procd escribe antes de reply |
| `CLONE_CHILD_SETTID` | child escribe tid en `child_tid_ptr` al entrar | `thread_t.clear_tid_ptr` |
| `CLONE_CHILD_CLEARTID` | en exit, zero ptr + FUTEX_WAKE | procd lo hace en `OP_THREAD_EXIT` |
| `CLONE_PARENT` | ppid del child = ppid del caller | OK |
| `CLONE_DETACHED` | legacy/deprecated | ignorar |
| `CLONE_NEWUSER`/`NS`/`PID`/... | namespaces | `-ENOSYS` · fuera scope |
| `CLONE_PTRACE` | tracer hereda al child | `-ENOSYS` · fuera scope |
| `CLONE_VFORK` | parent bloqueado hasta execve/exit | procd suspende caller, resume en EXEC/THREAD_EXIT del child |
| `CLONE_PIDFD` | retornar pidfd | fd común apuntando a slot |
| `CLONE_IO` | comparte io context | ignorar |

### 7.2 Canonical combos

- `pthread_create` (glibc/musl): `CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|
  CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID`
  → nuevo `thread_t` en mismo `proc_t`.
- `fork`: cero flags relevantes (kernel lo traduce a clone con `SIGCHLD`) →
  nuevo `proc_t`, copia eager de fs/files/sighand structs.
- `vfork`: `CLONE_VM|CLONE_VFORK|SIGCHLD` → nuevo `proc_t` *que comparte
  vspace*, parent suspendido.

### 7.3 procd handler · `OP_CLONE` thread path (pseudocode)

```
procd_handle_clone(req):
  parent_slot = req->caller_slot
  parent     = &g_table[parent_slot]

  if (req->clone.flags & CLONE_THREAD):
      assert req->clone.flags & CLONE_VM
      assert req->clone.flags & CLONE_SIGHAND
      tid_slot = thread_alloc()
      thread_t *t = &g_threads[tid_slot]
      t->owner_slot       = parent_slot
      t->tid              = next_tid++
      t->tls_base         = req->clone.tls
      t->ipc_buffer_vaddr = THREAD_IPC_BASE + (parent->n_threads * THREAD_IPC_STRIDE)
      t->clear_tid_ptr    = (flags & CLONE_CHILD_CLEARTID) ? req->clone.child_tid_ptr : 0

      seL4_TCB tcb = vka_alloc_tcb()
      seL4_TCB_Configure(tcb,
                         parent->fault_ep_badged,
                         parent->cspace_root, ZERO_DATA,
                         parent->vspace_root, ZERO_DATA,
                         t->ipc_buffer_vaddr, ipc_buffer_frame)
      seL4_TCB_SetTLSBase(tcb, t->tls_base)

      seL4_UserContext ctx = ...
      ctx.rip = req->clone.start_func
      ctx.rsp = req->clone.child_stack
      ctx.rax = 0
      seL4_TCB_WriteRegisters(tcb, true, 0, ..., &ctx)

      if (flags & CLONE_PARENT_SETTID):
          poke_parent_vaddr(parent, req->clone.parent_tid_ptr, t->tid)

      t->tcb = tcb
      parent->n_threads++
      publish(PROCD_EV_THREAD_BORN, parent_slot, t->tid)
      reply.result = t->tid
      reply.out_slot = parent_slot
      return

  else:
      /* fork-equivalent: nuevo proc_t, eager copy del vspace */
      ...
```

### 7.4 `OP_THREAD_EXIT` handler (pseudocode)

```
procd_handle_thread_exit(req):
  t = &g_threads[lookup_by_tid(req->tid)]
  owner = &g_table[t->owner_slot]

  if t->clear_tid_ptr != 0:
      poke_owner_vaddr(owner, t->clear_tid_ptr, 0)
      futex_wake(owner, t->clear_tid_ptr, 1)

  if t->robust_list_head:
      walk_robust_list(owner, t->robust_list_head)

  seL4_TCB_Suspend(t->tcb)
  vka_free_tcb(t->tcb)
  owner->n_threads--
  if owner->n_threads == 0:
      goto proc_exit
  thread_free(t)
  publish(PROCD_EV_THREAD_EXITED, owner_slot, t->tid)
```

### 7.5 Futex ops in scope

Hoy `lucas/threading.c` tiene `FUTEX_WAIT` + `FUTEX_WAKE`. M4-B agrega:

| Op | Semantics | Implementación |
|---|---|---|
| `FUTEX_WAIT` | bloquear si `*addr == expected` | ya existe |
| `FUTEX_WAKE` | despertar N waiters | ya existe |
| `FUTEX_REQUEUE` | wake N, requeue resto a `addr2` | nuevo |
| `FUTEX_CMP_REQUEUE` | igual + check `*addr2 == expected2` | nuevo |
| `FUTEX_WAKE_OP` | atomic op sobre addr2 + wake | nuevo |
| `FUTEX_PRIVATE_FLAG` | proceso-local | nuevo · decide tabla |
| `FUTEX_WAIT_BITSET` | wait con bitmask | nuevo |
| `FUTEX_WAKE_BITSET` | wake con bitmask | nuevo |

**Dónde vive el código**: lucas/threading.c. procd solo expone
`OP_SET_ROBUST` y `OP_THREAD_EXIT`; el walk del robust_list lo hace lucas
como side-effect de exit, contra el vspace del cliente. procd no necesita
estar mapped en cada vspace.

### 7.6 wait / zombies / SIGCHLD (pseudocode)

```
OP_EXIT(slot, code):
  proc_t *p = &g_table[slot];
  for t in threads_of(p): force_thread_exit(t);
  p->state = ZOMBIE
  p->exit_code = code
  if parent_exists(p->ppid):
      publish(PROCD_EV_SIGCHLD, p->ppid, slot, code)
  else:
      p->ppid = 1   /* reparent a init */
      publish(PROCD_EV_SIGCHLD, 1, slot, code)

OP_WAIT(caller, which, options):
  candidates = children_of(caller, which)
  for c in candidates:
    if c->state == ZOMBIE:
        reply.result   = c->slot
        reply.out_extra = c->exit_code
        c->state = DEAD
        schedule_reap(c)
        return
  if options & WNOHANG:
      reply.result = 0
      return
  /* bloquear: save reply cap, despertar en publish(SIGCHLD) */
```

**SIGCHLD aquí es solo un event en el ring**, no signal delivery real.
Traducción a signal real entregable es spec de signals.

---

## 8 · Error model + audit events

### 8.1 Return convention

procd devuelve `int32_t result` con convención Linux:
- `result >= 0` · éxito (slot, pid, tid, fd)
- `result < 0` · errno negativo

lucas/orch propagan sin reinterpretación; handlers de syscall mapean a
`rax = -errno` para el cliente Linux.

### 8.2 Failure taxonomy

| Caller | Razón | Retorno | Audit |
|---|---|---|---|
| Tier 0/1 | `OP_FORK`, table llena | `-EAGAIN` | `PROCD_EV_TABLE_FULL` |
| Tier 0/1 | `OP_FORK`, VKA agotada | `-ENOMEM` | `PROCD_EV_KMEM_EXHAUSTED` |
| Tier 2 | `OP_FORK` policy phantom | `slot_phantom` (≥0) | `PROCD_EV_PHANTOM_FORK` |
| Tier 3 | cualquier mutación | `-EPERM` | `PROCD_EV_DENIED_TIER3` |
| Cualquiera | `OP_WAIT` sin children | `-ECHILD` | — |
| Cualquiera | `OP_WAIT` con WNOHANG y nada listo | `0` | — |
| Caller no-sentinel | `OP_SET_TIER` / `OP_REBIND_FUNCTOR` | `-EPERM` | `PROCD_EV_BADGE_REJECT` |
| Cualquiera | slot inválido | `-ESRCH` | — |
| Cualquiera | `OP_CLONE` flag fuera de scope | `-ENOSYS` + log | `PROCD_EV_CLONE_FLAG_ENOSYS` |
| `OP_EXEC` | ELF inválido / no encuentra | `-ENOENT`/`-EINVAL` | `PROCD_EV_EXEC_FAIL` |

### 8.3 Event kinds

```c
typedef enum {
    /* Lifecycle */
    PROCD_EV_PROC_BORN          = 0x10,
    PROCD_EV_PROC_EXITED        = 0x11,
    PROCD_EV_PROC_REAPED        = 0x12,
    PROCD_EV_THREAD_BORN        = 0x13,
    PROCD_EV_THREAD_EXITED      = 0x14,
    PROCD_EV_SIGCHLD            = 0x15,
    PROCD_EV_EXEC_OK            = 0x16,

    /* Tier / functor mutation */
    PROCD_EV_TIER_CHANGED       = 0x20,
    PROCD_EV_FUNCTOR_REBOUND    = 0x21,
    PROCD_EV_PHANTOM_FORK       = 0x22,
    PROCD_EV_DENIED_TIER3       = 0x23,

    /* Errores recuperables */
    PROCD_EV_TABLE_FULL         = 0x30,
    PROCD_EV_KMEM_EXHAUSTED     = 0x31,
    PROCD_EV_BADGE_REJECT       = 0x32,
    PROCD_EV_CLONE_FLAG_ENOSYS  = 0x33,
    PROCD_EV_EXEC_FAIL          = 0x34,

    /* Sistema */
    PROCD_EV_RING_OVERFLOW      = 0x40,
    PROCD_EV_CONSUMER_LAG       = 0x41,
} procd_event_kind_t;
```

### 8.4 Audit bridge

Bridge thread en orch:
1. Suscribe NTF a procd.
2. Drena ring, traduce cada `procd_event_t` a `audit_event_t` (formato
   existente en `include/orch/audit.h`).
3. Llama al sink existente `audit_append`.

Operador con `sentinel-log` ve fork/execve/tier-change/phantom intercalados
con kernel-fault y FS-write.

### 8.5 Catastrophic failures

- **procd crashea**: orch detecta NTF channel muerto vía fault EP de procd
  (Path D). Reacción: panic del sistema (procd es load-bearing). procd
  watchdog/respawn explicitly out · futuro spec.
- **SHM corrompido** (magic inválido): orch/lucas panic en startup. Solo
  si root mintea mal · bug, no condición de operación.
- **Versión SHM incompatible**: build-time check, falla con mensaje claro.

---

## 9 · Testing strategy

### 9.1 Unit tests (`src/test/procd_unit.c`)

- `test_table_alloc_free` · alloc/free slots, max=256, EAGAIN al overflow.
- `test_seqlock_round_trip` · writer + 4 readers simulan races, ningún reader
  ve odd version.
- `test_event_ring_overflow` · llenar ring N+5, verificar `EV_RING_OVERFLOW`.
- `test_clone_flag_validation` · combinaciones inválidas → `-ENOSYS` + log.
- `test_tier_transition_matrix` · 4×4 tier_old→tier_new, functor binding
  default consistente.

### 9.2 Smoke (QEMU serial scrape)

Nuevos targets en `scripts/smoke-procd.sh`, agregados al harness de `just smoke`:

| Test | Pattern esperado en serial |
|---|---|
| `smoke_procd_spawn` | `[procd] slot 1 born fake_pid=… tier=0` + `hello world` |
| `smoke_procd_fork` | `[procd] slot 2 born (fork from 1)` + parent `child=…` |
| `smoke_procd_clone_thread` | `[procd] thread 0x2 born owner=1` + pthread output |
| `smoke_procd_wait` | `[procd] slot 2 zombie` + parent `wait → 42` |
| `smoke_procd_tier_promote` | `SG_RULE_FIRED` + `[procd] slot 1 tier 0→2` + `EV_FUNCTOR_REBOUND fs=shadow net=phantom` |
| `smoke_procd_phantom_fork` | `[procd] EV_PHANTOM_FORK` + cliente ve PID válido sin TCB real |
| `smoke_procd_execve` | `[procd] slot 1 execve(/busybox)` + banner |
| `smoke_procd_process_groups` | setsid + setpgid · verificar getpgid |
| `smoke_procd_futex_requeue` | pthread cond_signal/broadcast · todos despiertan |
| `smoke_procd_robust_list` | thread muere con futex tomado · próximo lock → `OWNER_DIED` |

### 9.3 E2E demo (extensión del actual `agent_deception.py`)

- **Nuevo Stage 6 · "Lateral fork attempt"**: malware fork desde Tier 2.
- Operator ve `[procd] EV_PHANTOM_FORK`.
- Cliente Linux imprime `[child] alive` *consistente con su realidad mentida*,
  pero operator ve que no hay TCB real.
- Cierra el ciclo narrativo: deception en FS + NET + **PROC**.
- Tag de release: `v0.25.0-procd`.

### 9.4 Regression

- `just smoke` con tests existentes (46+/46+) debe pasar.
- Stress: 10 sotboxes concurrentes con 4 threads cada uno · sin VKA leak.
- `inject-script /agent_deception.py` (demo actual) funciona idéntico aunque
  internamente pase por procd.

### 9.5 Performance baselines

Commitear en `docs/bench/procd-baseline.md`:

| Métrica | Baseline esperado |
|---|---|
| Spawn cold latency | < 5 ms |
| Fork latency | < 8 ms |
| Clone-thread latency | < 2 ms |
| Tier-check (SHM read) | < 100 ns |
| `OP_SET_TIER` round-trip | < 50 μs |

---

## 10 · Implementation phasing

**Approach chosen: Bottom-up scaffold-first.** PRs chicos, sistema siempre
booteando, alineado con cómo levantamos `sotguard` y `net-phantom`.

| PR | Contenido | Smoke debe |
|---|---|---|
| 1 | procd ELF scaffold · Path D spawn por root · IPC stub · CMake target | Bootea, procd loguea "alive", smoke 46/46 pasa |
| 2 | `include/procd/proto.h` + `include/procd/proc.h` ABI completa | Headers compilan, no usage aún |
| 3 | SHM region · header + tabla vacía · seqlock primitives | Unit tests seqlock + alloc/free pasan |
| 4 | Event ring · publish/consume · NTF mint a orch | Unit test ring overflow + bridge thread orch consume |
| 5 | `OP_SPAWN` migrado de orch a procd · orch ahora hace `seL4_Call` | `smoke_procd_spawn` pasa, demo actual sigue funcionando |
| 6 | `OP_FORK` + `OP_EXIT` + `OP_WAIT` + zombies | `smoke_procd_fork`, `smoke_procd_wait` |
| 7 | `OP_EXEC` migrado | `smoke_procd_execve` |
| 8 | `OP_CLONE` thread path · `OP_THREAD_EXIT` · CLONE_VM/THREAD/SETTLS/CHILD_CLEARTID | `smoke_procd_clone_thread` |
| 9 | `OP_SETSID` / `OP_SETPGID` / `OP_GETPGID` · process groups | `smoke_procd_process_groups` |
| 10 | Tier mutation (`OP_SET_TIER`) + functor table + sentinel→procd events | `smoke_procd_tier_promote` |
| 11 | Phantom fork policy gate (Tier 2) | `smoke_procd_phantom_fork` |
| 12 | Futex variants: REQUEUE, CMP_REQUEUE, WAKE_OP | `smoke_procd_futex_requeue` |
| 13 | Robust list · `OP_SET_ROBUST` · walk en thread_exit | `smoke_procd_robust_list` |
| 14 | Remaining CLONE flags (FS, FILES, SIGHAND, PARENT, PARENT_SETTID, VFORK, PIDFD) | pthread-heavy Python program corre |
| 15 | E2E demo Stage 6 · audit-trail bridge consolidado · perf baselines | Tag `v0.25.0-procd` |

Cada PR debe cerrar con: smoke 46+/46+, lint clean, conventional commit,
update HORIZON.md L9 line.

---

## 11 · Open questions / future specs

Cada uno es su propio spec con su propio diseño + plan + implementación:

1. **MCS kernel migration** · tier ↔ scheduling-context budget mapping ·
   tiempo como capacidad. Pre-req conceptual: este spec.
2. **SMP / multi-core multikernel** · `KernelMaxNumNodes > 1`, procd
   per-core, cross-core IPC explícito. Pre-req: M2-M3 estables.
3. **Copy-on-write fork** · page-fault EP, write-protect, COW miss handler.
   Pre-req: este spec.
4. **Real signal delivery** · `kill`, `sigaction`, `sigprocmask`, `signalfd`.
   Pre-req: este spec.
5. **F_proc en LUCAS handlers** · `getpid`/`getppid`/`fork`/`execve`/`getppid`/
   `wait4` mentirosos para Tier 2 cuando `functor_proc != IDENTITY`. Toca 6
   handlers. Pre-req: este spec.
6. **Namespaces** · `CLONE_NEWUSER`/`NEWNS`/`NEWPID`/etc.
7. **ptrace** · `PTRACE_TRACEME`, `PEEKDATA`/`POKEDATA`/`CONT`/`GETREGS`.
8. **procd watchdog/respawn** · sobrevivir crashes de procd.
9. **clone3** · API moderna · `struct clone_args`.

---

## 12 · References

- `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` ·
  killer-feature design, deception functor (sotFS-ι, sotFS-κ), L11-δ.
- `docs/decisions/0007-isabelle-manual-specs.md`
- ADR-007 (`docs/superpowers/specs/2026-05-22-adr-007-path-d-sibling-spawn.md`) ·
  Path D sibling spawn.
- ADR-008 (`docs/superpowers/specs/2026-05-23-adr-008-nbsend-over-call.md`) ·
  NBSend vs Call.
- `docs/HORIZON.md` · L9 "Concurrency Story".
- Barrelfish (Baumann et al., 2009) · "The Multikernel: a new OS architecture
  for scalable multicore systems" · para el spec de SMP follow-up.
