# Arc C2 · demo mode · narrative, observability, integrity

> **Status**: Approved design (autonomous — decisions documented here per the operator's standing authorization to run B/C1/C2 straight through).
> **Tag candidate**: `v0.39.0-demomode` (confirm at closure).
> **Arc**: C2 of the demo-hardening set (A loader · B reaper · C1 log hygiene · **C2 demo mode**). Addresses the remaining demo-feedback items **#3, #4, #7, #9, #10, #11, #14, #15** — turning the flat boot trace into a legible, phase-structured demo with an incident summary, a benign baseline, a post-attack integrity proof, and bounded claims.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

After C1 the individual lines read honestly, but the *demo as a whole* is still a flat, unlabeled wall of trace with no narrative: a viewer can't tell which phase they're in, can't separate the guest program's own output from sotOs's system trace, sees no benign baseline to contrast the attack against, gets no incident summary, no integrity proof that real data survived, and a closing line that doesn't bound what was actually shown. C2 adds a thin **demo-mode narrative layer** over the existing capabilities (it does not add OS features — it makes the existing ones legible and honest).

### 1.2 Scope

| # | Item | Change |
|---|---|---|
| #9 | **Phase labels** | A `banner <text>` sotShell command that prints a framed `═══ <text> ═══` line; insert phase banners into `demo_commands[]` (PHASE 1 baseline · 2 compiler · 3 deception/attack · 4 persistence/reboot · 5 summary). |
| #7 | **Baseline benign vs payload** | In PHASE 1, run a *benign* action (a normal file read + a benign compile/run) that produces **no** suspicion promotion, so the later attack's promotion is a visible contrast. |
| #3 | **Guest stdout vs system trace** | Tag bytes a sotbox writes to fd 1/2 (`lucas_sys_write`) with a `│guest:<pid>│` line-prefix, so the guest program's own output is visually distinct from sotOs `[subsystem]` trace. |
| #4 | **Incident summary** | An aggregator over the existing sentinel log (`ORCH_OP_QUERY_SENTINEL_LOG` → `orch_sentinel_log_reply_t`): per-pid highest score, tier reached, count + kinds of events, verdict (benign / suspect / hostile). |
| #11 | **`incident` command** | A sotShell `incident` command that renders the §#4 summary (distinct from the existing raw `sentinel-log` dump). **Decision:** an `incident` command on the existing sotShell, **not** a new `sotctl` binary (sotctl does not exist; a new binary is unjustified for one summary view). Run it as the PHASE 5 demo step. |
| #14 | **Integrity check post-attack** | A `verify` demo step that re-reads a known *real* file (`/welcome` = `"HOLA from sotFS-α DPO\n"`) after the attack/deception phase and confirms it is byte-intact — proving the deception never mutated real data. Gate `DEMO·integrity-ok`. |
| #15 | **Bounded claims** | Replace the closing `[sotshell] demo done · L4-Phase-C v2 complete` with a bounded summary line stating exactly what was demonstrated (in-OS compile+run · deception bait + graded trust · WAL persistence across simreboot · zombie-reaper · writable binstore) and explicitly what was **not** claimed (no real exploit, no external network, scope-reduced simreboot teardown). |
| #10 | **Demo seed** | A fixed `arc4random` seed (demo-mode only) so the display-pid sequence is reproducible across runs. **Decision (risk-bounded):** seed only the **display-pid** stream, NOT the ASLR jitter stream (keep ASLR entropy). If a single shared `arc4random` source can't be split without regressions, **defer #10** and document it (lowest-value item · reproducibility nicety). |

### 1.3 Non-goals

- **No new OS capability** — C2 is presentation/aggregation over existing features. The incident summary reads the existing sentinel log; the integrity check re-reads an existing file; phases/baseline are demo-script structure.
- **No real second output device** — "separate guest stdout" is a *line-prefix tag* on the one serial console, not a second UART (single-serial environment).
- **No new `sotctl` binary** (#11 → sotShell command).
- **No always-on RNG determinism** — the demo seed, if shipped, is demo-mode-gated and never weakens ASLR.

---

## 2 · Architecture

A thin layer, mostly in `src/sotshell/main.c` (the demo driver) + two small touches elsewhere:

- **Phases/baseline/bounded-claims/incident/verify** are sotShell `demo_commands[]` entries + two new commands (`banner`, `incident`, and a `verify <path> <expected-substr>` or a dedicated integrity step). No orch/lucas change except the incident aggregator (which can live in sotShell, building the summary from the `sentinel-log` reply it already knows how to fetch).
- **Guest-stdout tag (#3)** is the one kernel-path touch: `lucas_sys_write` for fd 1/2 prefixes a `│guest:<pid>│ ` marker at line starts. Bounded, no logic change.
- **Demo seed (#10)** touches the `arc4random` bootstrap seeding; risk-bounded + deferrable.

### 2.1 Incident summary (data already available)

`orch_sentinel_log_reply_t` holds up to 16 `{seq, fake_pid, display_pid, kind, arg0, arg1}` entries. The aggregator folds them per `fake_pid`: count, distinct kinds, and (from the tier the sentinel assigned) a verdict label. The summary prints one block per pid that produced events:

```
═══ INCIDENT SUMMARY ═══
  pid=N (display=M) · 3 events · cred-access ×1, honey-read ×2 · tier=hostile (T2) · VERDICT: hostile — promoted on graded suspicion
  pid=K (display=J) · 1 event · file-write ×1 · tier=untrusted (T0) · VERDICT: benign
  total: 2 processes observed · 1 hostile · 0 data exfiltrated to real network (phantom-redirected)
```

### 2.2 Phase structure (demo_commands)

```
banner PHASE 1 · BASELINE (benign)        → cat /welcome ; a benign compile+run (no promotion)
banner PHASE 2 · IN-OS COMPILER           → tcc -run ; tcc emit + run ; bininstall + updatable tcc
banner PHASE 3 · DECEPTION + GRADED TRUST  → honey reads · cred recon · tier promotions · phantom redirect
banner PHASE 4 · PERSISTENCE + REBOOT      → plant · simreboot cascade · WAL replay
banner PHASE 5 · SUMMARY                   → incident ; verify /welcome ; bounded-claims closing
```

---

## 3 · Components and ownership

| Unit | File(s) | Items |
|---|---|---|
| `banner` command + phase entries + baseline + bounded closing | `src/sotshell/main.c` | #9, #7, #15 |
| `incident` command + aggregator | `src/sotshell/main.c` | #4, #11 |
| `verify` integrity step | `src/sotshell/main.c` (+ reuse `run`/`cat` read path) | #14 |
| Guest-stdout line tag | `src/lucas/handlers_fs.c` (`lucas_sys_write` fd 1/2) | #3 |
| Demo seed (optional) | `src/orch/bootstrap.c` (arc4random seed) | #10 |
| Gates | `scripts/smoke-procd.sh` | #4, #14 |

---

## 4 · Testing

- **`DEMO·phase-banners`** — the five `═══ PHASE N · … ═══` banners appear in order.
- **`DEMO·incident-summary`** — `═══ INCIDENT SUMMARY ═══` with at least one `VERDICT:` line (the attack pid shows `hostile`).
- **`DEMO·integrity-ok`** — post-attack `verify /welcome` confirms the real file is byte-intact (`[verify] /welcome OK · real data intact`).
- **`DEMO·guest-tag`** — guest program output carries the `│guest:` prefix (a `tcc -run` / hello program line).
- **Regression-delta (fresh image):** all prior gates green — `SENTINEL·*` (the incident summary reads the same log that feeds them), `RWBIN·*`, `MIGRAR·*`, `REAPER·selftest`, `TCC·*`, `LIBC·*`, simreboot. The phase banners + baseline must not perturb the existing sentinel scoring (baseline is benign by construction).

---

## 5 · Phasing (→ implementation plan)

~6 PRs, stacked, super-PR squashed to main on close:

1. **`banner` + phase structure + baseline + bounded closing** (#9, #7, #15) — demo-script-only; lowest risk; immediately legible. Gate `DEMO·phase-banners`.
2. **Guest-stdout tag** (#3) — `lucas_sys_write` fd 1/2 line-prefix. Gate `DEMO·guest-tag`. Verify no existing output-matching gate breaks (grep first).
3. **Incident aggregator + `incident` command** (#4, #11) — build summary from the sentinel-log reply; PHASE 5 step. Gate `DEMO·incident-summary`.
4. **Integrity check** (#14) — `verify` step re-reading `/welcome`; PHASE 5 step. Gate `DEMO·integrity-ok`.
5. **Demo seed** (#10) — fixed display-pid seed (demo-mode), ASLR untouched; **defer + document if it risks regressions**.
6. **Closure** — HORIZON (C2 done · 15-pt feedback closed) + CHANGELOG; tag `v0.39.0-demomode`.

---

## 6 · Architectural risks

1. **Guest-stdout prefixing corrupting output / breaking a gate (#3)** — a per-write prefix could split a line a gate matches. *Mitigation: prefix at line starts only; grep all output-matching gates first; PHASE-2 guest lines (tcc/hello) are the only guest output and have their own gates that match the payload text, not the prefix.*
2. **Incident summary drift from sentinel truth (#4)** — the summary must reflect the same scoring the tiers use. *Mitigation: it reads the authoritative `ORCH_OP_QUERY_SENTINEL_LOG`; it derives, never re-scores.*
3. **Demo seed weakening ASLR or shifting gate-matched pids (#10)** — *Mitigation: seed only the display-pid stream, never ASLR; defer if the source can't be split cleanly. Lowest-value item.*
4. **Baseline perturbing the attack scoring (#7)** — a benign baseline that accidentally promotes would muddy the contrast. *Mitigation: baseline uses only stdout/benign reads (no honey, no cred path, no non-local connect) — below every sentinel threshold by construction.*
5. **Demo length / boot depth** — more demo steps push later gates deeper into the (flaky) single-boot window. *Mitigation: put the new summary/verify steps in PHASE 5 (after the load-bearing gates already fired); judge by regression-delta.*

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| #9 phase labels | §1.2, §2.2, §5 PR1 |
| #7 baseline benign vs payload | §1.2, §2.2, §5 PR1, §6.4 |
| #3 guest stdout tag | §1.2, §2, §5 PR2, §6.1 |
| #4 incident summary | §1.2, §2.1, §5 PR3 |
| #11 incident command (not sotctl) | §1.2, §3, §5 PR3 |
| #14 integrity check | §1.2, §5 PR4 |
| #15 bounded claims | §1.2, §5 PR1 |
| #10 demo seed (deferrable) | §1.2, §5 PR5, §6.3 |
| closure + tag | §5 PR6 |
