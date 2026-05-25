# sotGuard Forensic Capability · Live-Dump + Composite RECON-EXFIL Rule

**Status:** ADR · pure docs · companion to the sotGuard forensic batch
(Sibling F1 · `dump-heap` sotShell command; Sibling F2 · composite
`SG_RULE_RECON_EXFIL` correlation rule; this memo · the architectural
narrative that ties the two together).

**Date:** 2026-05-25

---

## 1. TL;DR

sotShell's new `dump-heap <pid> <out_path>` command captures a sotbox's
heap memory range (`st->brk_base .. st->brk_top`, capped at 1 MiB) to a
sotfs-backed file via the existing `lucas_sotfs_plant` write API.  In
isolation it is an operator-driven forensic primitive · a way for the
human at the sotShell to freeze a sotbox's working set at a chosen
instant.  Combined with sotGuard's per-pid policy engine, however, it
becomes an **automatic forensic snapshot at Tier-2 promotion** ·
captures the malware's secrets (encryption keys, exfiltrated tokens,
stage-2 payloads, C2 protocol fragments) **before** the deception layer
engages and the sotbox starts seeing phantom data.

This ADR documents:

1. *why* live-dump matters for STAR threat-intel collection,
2. *how* the `dump-heap` command works (sibling F1),
3. *how* the composite `EV_FS_READ → EV_NET_CONNECT` correlation rule
   (sibling F2) auto-invokes `dump-heap` at the exact moment of
   promotion, and
4. *what* the forensic chain of custody looks like end-to-end (sotfs
   WAL + TPM Quote of the OBSD-η PCR set).

The end state: when a sotbox earns Tier-2 promotion via the recon+exfil
pattern, sotGuard fires `dump-heap` **before** the `is_shadow = true`
swap, so the captured heap contains the malware's *real* state · not
the post-deception state it would build up against phantom responses.

---

## 2. Why Live-Dump Matters for STAR Threat Intel

### 2.1 The pre-forensic gap (today)

The STAR data path is live end-to-end since v0.15.0
(`docs/star-net-deception-complete.md`).  When a sotbox is promoted to
Tier-2 · by `pledge_violations >= 3`, by TCP_OPEN to a non-local
destination, or by the curvature trigger · the next `sendto` routes
through `phantom_record_redirect` and the next `recvfrom` unblocks
with synthetic phantom bytes.  From that moment on, every byte the
malware writes to the network is consumed by net-phantom and every
byte it reads back is a Persona-generated lie.

The intelligence value of that lie is significant: the operator gets
a trace of what the malware would have said to its C2 server.  But
there is a structural gap on the other side of the promotion moment:

> **At the instant of promotion, the sotbox's in-memory state · the
> heap region the malware built during the recon phase · contains the
> secrets it was about to ship.  None of that state is captured
> anywhere.  It is overwritten as the sotbox chases phantom
> responses.**

What the operator never sees today: AES/ChaCha20/RC4 keys staged
immediately before the first `connect()` to a key-escrow C2;
plaintext exfil staging buffers (credentials harvested from
`/etc/passwd`, browser cred stores, `/proc/<pid>/environ`) built up
before base64-encode + POST; stage-2 payloads decompressed from a
stage-1 dropper but not yet jumped into; C2 protocol fragments
(handshake nonces, session IDs, beacon UUIDs) staged before the first
wire byte.

The phantom data path captures the **behaviour** on the wire.
Live-dump captures the **secrets** that behaviour was about to encode.

### 2.2 What dump-heap unlocks

A 1 MiB snapshot of `st->brk_base .. st->brk_top` at the moment of
Tier-2 promotion is enough to extract:

- **Symmetric keys.**  Off-the-shelf packers stage the encryption key
  as a plain byte buffer before the first `EVP_EncryptInit_ex` call.
  A 16/24/32-byte high-entropy run within ~4 KiB of an `OpenSSL` magic
  string or a Mbed-TLS context header is almost always the key.
- **Plaintext exfil staging buffers.**  Credential harvesters build a
  single textual buffer ("user=root\npasshash=..." or JSON) before
  `send`.  That buffer lives in the heap.
- **Stage-2 bytes.**  Unpacked PE/ELF blobs in the heap carry their
  recognisable headers (`MZ`, `\x7fELF`); the operator carves them out
  and analyses statically without letting them execute.
- **C2 metadata.**  Beacon IDs, session keys, victim fingerprints ·
  enough to correlate this sotbox's malware with prior corpus
  campaigns.

The malware was about to send these to a real C2.  Tier-2 promotion
freezes the bytes in `/tmp/dump-N.bin` instead of flying them out.

---

## 3. The `dump-heap` Command (Sibling F1)

The mechanical primitive is intentionally minimal.  A verbatim shell
session from sibling F1's PR:

```
sotos> dump-heap 0xab23ef91 /tmp/exfil-evidence.bin
[dump-heap] pid=1 bytes=187392 path=/tmp/exfil-evidence.bin
sotos>
```

The implementation properties:

- **Source range.**  Reads exactly `st->brk_base .. st->brk_top` for
  the target sotbox.  Stack, code, read-only data, and mmap segments
  are excluded.
- **Cap.**  Hard-capped at 1 MiB to bound the diagnostic cost and
  avoid OOM-by-dump.  If the heap is larger, the first 1 MiB is
  written and the byte count reflects the truncation.
- **Write path.**  Bytes flow through `lucas_sotfs_plant` · the same
  transactional write API that the rest of sotFS uses, inheriting WAL
  semantics for free (cf. `docs/sotFS-delta-formal-memo.md`).
- **Allocation.**  Bounded static buffer in the handler · no `malloc`,
  no dynamic allocation in the dispatch path.  Matters because
  dump-heap is invocable from a Tier-2 promotion hook where the orch
  is already under load.
- **Cross-pid safety.**  The read uses `lucas_copy_from_client`,
  bounded to the target's vspace.  A dump-heap of pid=A cannot reach
  into pid=B's heap (or the orch's own heap) · the same kernel
  invariant that gates every `read()` syscall.

The command is wired in two places:

- **Interactive sotShell.**  Operator types `dump-heap <pid> <path>`
  in the sotShell REPL.  Used today for manual forensic capture
  (Scenario A in section 6).
- **sotGuard policy hook.**  The composite RECON-EXFIL rule (sibling
  F2 · section 4) invokes the same handler programmatically before
  promoting to Tier-2.  Used for automatic capture (Scenario B in
  section 6).

---

## 4. The Composite RECON-EXFIL Rule (Sibling F2)

### 4.1 Why composite rules at all

The existing sentinel rules described in `docs/star-tier2-auto-promote.md`
and `docs/star-tier2-net-autopromote.md` are **flat triggers**: each
sentinel event (`PLEDGE_VIOLATION`, `TCP_OPEN`, `DNS_HIT`,
`CURVATURE`) is evaluated independently against a per-pid threshold.
A flat trigger cannot express the pattern that human analysts find
most diagnostic:

> "Sotbox X read `/etc/passwd` *and then within a short window* opened
> a TCP connection to a non-local IP."

Each half of that pattern in isolation is noise.  `cat /etc/passwd`
during a legitimate `getent passwd` lookup is fine.  An outbound TCP
connection from a network daemon to a 10.0.0.0/8 destination is fine.
The conjunction · *recon followed by exfil* · is the signal.

### 4.2 The rule

sotGuard introduces a per-pid context that carries a small bag of
state between sentinel events.  Sibling F2 adds the first composite
rule:

```
EV_FS_READ "/etc/passwd"              → recon_score += 5
EV_FS_READ "/proc/self/maps"          → recon_score += 5
EV_FS_READ "/proc/self/status"        → recon_score += 3
EV_FS_READ "~/.ssh/id_rsa"            → recon_score += 7
EV_NET_CONNECT non-local IP
        && recon_score > 3            → fire SG_RULE_RECON_EXFIL
                                        promote pid to Tier-2 IMMEDIATELY
                                        AUTO-INVOKE dump-heap(pid, /tmp/auto-dump-<pid>.bin)
```

The scores are illustrative · the actual table lives in
`include/sotguard/policy.h` and is meant to be tuned per deployment.
The decisive property is the *threshold*: a single non-local connect
on its own is not enough; the sotbox must have already touched a
recon-relevant path.

### 4.3 Ordering: dump-heap fires BEFORE is_shadow

This is the load-bearing design choice in the whole batch.  The rule
fires inside the sentinel callback for `EV_NET_CONNECT`, which today
sits at `src/sentinel/main.c` immediately before
`seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER, ...)`.  The composite rule
inserts dump-heap **between** the threshold check and the promote
call:

```
sentinel sees EV_NET_CONNECT
  │
  ▼ recon_score > 3 ?
  │ yes
  ▼
SG_RULE_RECON_EXFIL fires
  │
  ▼
lucas_dump_heap(pid, "/tmp/auto-dump-<pid>.bin")   ← heap captured here
  │
  ▼
seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER, pid=<pid>, tier=2)
  │
  ▼
lucas_set_tier(st, 2) → st->is_shadow = true       ← deception now active
  │
  ▼ next sendto
phantom_record_redirect()                          ← malware sees phantom bytes
```

The 1 MiB dumped in step 3 is the *pre-deception* heap.  If the
ordering were reversed · if the dump happened after `is_shadow = true`
· the sotbox might already have processed one phantom response, and
the heap would reflect the *post-deception* state, contaminating the
forensic value.  Today there is a single-call-site invariant: never
return from the `EV_NET_CONNECT` handler with `is_shadow = true`
before `lucas_dump_heap` has returned.

---

## 5. Forensic Chain of Custody

The dump file is the start of a chain that must be defensible if the
threat intel ever feeds into a real incident response.  Three links:

1. **sotFS WAL.**  Every byte written via `lucas_sotfs_plant` lands in
   the write-ahead log (cf. `docs/sotFS-delta-formal-memo.md`, the
   atomicity proof for `plant`).  A dump-heap that survives a crash is
   either fully present (with a valid CRC trailer) or absent · never
   half-written.  The log is append-only and carries a per-record
   timestamp from the orch's monotonic clock.

2. **sotShell retrieval.**  `cat /tmp/dump-N.bin` reads the file back
   through the same sotFS read path that every other sotShell file
   operation uses.  A sentinel `EV_FS_READ` is emitted for the
   operator's read; the forensic read is itself logged.

3. **TPM Quote.**  The OBSD-η bundle (`docs/obsd-eta-bundle.md`)
   defines the PCR allocation, and the relevant PCRs are extended on
   every WAL commit.  A TPM Quote covering that PCR set after a
   dump-heap seals the WAL state · and by transitivity the dump
   bytes · into an analyst-verifiable blob.  Chain:

   ```
   malware heap bytes  ──lucas_copy_from_client──►  sotShell static buffer
                                                            │
                                                            ▼ lucas_sotfs_plant
                       sotFS WAL record (CRC + timestamp)  ──WAL commit──►  TPM PCR
                                                                                │
                                                                                ▼ AIK-signed
                                                                      verifiable evidence
   ```

   Without a TPM (dev / pre-prod), the chain truncates at the WAL
   record but the CRC + timestamp tuple is still sufficient for
   internal triage.

---

## 6. Operator Runbook

### 6.1 Scenario A · manual forensic snapshot after operator-observed promotion

Operator notices a sotbox sitting at Tier-2 and wants to grab its
heap before it ages out:

```
sotos> sotinfo
[sotBox pid=1 TIER2] · pledge_violations=4 phantom_redirects=2
sotos> dump-heap 1 /tmp/forensic-1.bin
[dump-heap] pid=1 bytes=204800 path=/tmp/forensic-1.bin
sotos> cat /tmp/forensic-1.bin
<binary blob · pipe through `xxd` or feed to the analyst's IDA / Ghidra / radare2>
```

The operator's `sotinfo` call sees that pid=1 is in TIER2 and decides
to snapshot.  204 800 bytes (= 200 KiB) of heap come back, which is a
typical size for a small recon agent.

### 6.2 Scenario B · automatic via sotGuard rule

The same scenario, but driven by the composite RECON-EXFIL rule.  The
operator's terminal shows only the rule's diagnostic lines · no human
action is required:

```
# Sotbox at pid=1 reads /etc/passwd as part of its recon stage,
# then ten milliseconds later attempts to connect to 1.2.3.4:443.
[sentinel] EV_FS_READ pid=1 path=/etc/passwd recon_score=5
[sentinel] EV_NET_CONNECT pid=1 dst=1.2.3.4:443 recon_score=5
[sotguard] SG_RULE_RECON_EXFIL fired pid=1 (recon_score=5 > threshold=3)
[sotguard] auto-invoking dump-heap pid=1 /tmp/auto-dump-1.bin
[dump-heap] pid=1 bytes=187392 path=/tmp/auto-dump-1.bin
[functor]  pid=1 transition F_0 → F_2
[sotbox]   pid=1 is_shadow=true (Tier-2 deception engaged)
# heap captured BEFORE Tier-2 deception activated · contains real state
```

The five-line block above is the entire operator-facing footprint of
an automatic capture.  The dump lives at `/tmp/auto-dump-1.bin` and is
available via the same `cat` path as in Scenario A.

### 6.3 Triage workflow

After either scenario, the analyst's first three moves:
`xxd /tmp/forensic-1.bin | less` for strings + `MZ`/`\x7fELF` headers;
`strings -n 8 ... | grep -E 'http|user=|pass|key|token'` for plaintext
credentials and URLs; entropy histogram (`ent`, `binwalk -E`) · the
16/24/32-byte high-entropy plateaus are where the symmetric keys live.

---

## 7. Caveats and Future Work

The capability lands deliberately small.  Known limitations:

- **Heap-only scope.**  Today only the heap range (`brk_base .. brk_top`)
  is captured.  Stack and writable mmap regions are not.  A loader
  that stages its key on the stack (rare but possible) escapes the
  dump.  Future work: extend `dump-heap` to `dump-regions <pid>
  <path>` and capture heap + stack + writable mmap, each with its own
  range record in the dump trailer.

- **1 MiB cap.**  Larger heaps need page-by-page streaming · today
  the cap is enforced as a hard ceiling in the static buffer.  A
  future PR can replace the static buffer with a fixed-stride
  streaming loop (read 64 KiB, plant, repeat) that scales to the full
  heap without changing the allocation discipline.

- **Auto-dump on every promotion vs operator-only.**  Sibling F2 wires
  the auto-dump path for the composite RECON-EXFIL rule only.  An
  obvious extension is to auto-dump on **every** Tier-2 promotion,
  regardless of which sentinel rule fired.  The trade-off is disk
  usage · a flap-prone pledge violator could fill sotfs.  The
  conservative choice today is "auto-dump only when the rule that
  fired is itself high-confidence", which means the RECON-EXFIL
  composite (high signal-to-noise) but **not** raw pledge violations
  (often noisy and benign).  A per-rule dump-on-promotion bit in
  `include/sotguard/policy.h` is the natural switch.

- **Encrypted exfil.**  If the malware encrypts payloads *before* the
  exfil, the dump contains both ciphertext and the key material that
  was used to encrypt it · which is exactly what the analyst wants
  for offline decryption.  The dump is therefore *more* useful
  against encrypted exfil than against plaintext exfil; the operator
  should not assume that an unreadable dump means "encrypted and
  lost".  Look for the key first.

- **Cross-pid corruption.**  As called out in section 3,
  `lucas_copy_from_client` is bounded to the target's vspace.  A
  dump-heap of pid=A cannot read pid=B's heap.  This is a kernel-level
  invariant · the same one that prevents any cross-pid read elsewhere
  in the system · and is not a property of dump-heap itself.  No
  additional review of cross-pid safety is needed because dump-heap
  reuses the existing primitive.

- **Composite rule scope.**  Sibling F2 lands exactly one composite
  rule (`SG_RULE_RECON_EXFIL`).  Backlog candidates already in scope
  for the infrastructure: TIMING-SCAN-EXFIL (N `EV_FS_OPEN` in a
  window then non-local connect), DNS-TUNNEL (> K lookups with > L
  bytes of label entropy), PROCESS-INJECT (`ptrace`/`process_vm_writev`
  followed by injected-pid exfil).  Each rule lives in
  `src/sotguard/rules.c` as one function plus one table entry.

- **Time semantics.**  The "within a short window" half of the
  composite rule today uses the orch's monotonic clock with a 5 s
  default window.  This is configurable via
  `CONFIG_SOTGUARD_COMPOSITE_WINDOW_MS`.  Adversaries who pace their
  recon and exfil more than 5 s apart escape the rule · widening the
  window trades false positives for coverage.

---

## 8. References

- **Sibling F1** · `dump-heap` sotShell command (the primitive).
- **Sibling F2** · composite `SG_RULE_RECON_EXFIL` rule (the policy
  that drives the primitive).
- **sotGuard core ADR** · `docs/sotguard-core-architecture.md` ·
  per-pid context, rule evaluation order, sentinel-to-orch event
  marshalling (forthcoming).
- **sotFS WAL / `lucas_sotfs_plant`** · `docs/sotFS-delta-formal-memo.md`
  · the transactional write API that gives dump-heap its
  chain-of-custody-by-default property.
- **STAR Tier-2 auto-promote** · `docs/star-tier2-auto-promote.md` ·
  the pledge-violation trigger and the flat-trigger taxonomy this
  composite rule extends.
- **STAR Tier-2 net auto-promote** · `docs/star-tier2-net-autopromote.md`
  · TCP_OPEN / DNS_HIT triggers that promote without forensic capture.
- **STAR phantom data path** · `docs/star-net-deception-complete.md` ·
  what happens *after* Tier-2 promotion (and the forensic dump).
- **OBSD-η** · `docs/obsd-eta-bundle.md` · the TPM PCR allocation that
  closes the chain of custody at the platform level.
