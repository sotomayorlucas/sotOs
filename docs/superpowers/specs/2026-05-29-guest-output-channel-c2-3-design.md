# Fix C2 #3 · guest-output channel · per-sotbox line buffering

> **Status**: Approved design (autonomous · decisions documented). Re-do of the v0.39.0 attempt reverted in v0.39.1.
> **Tag candidate**: `v0.41.0-guest-channel`.
> **Goal**: Make a guest program's own stdout/stderr visually distinct from the OS `[subsystem]` system trace on the shared serial, **correctly** — every guest line tagged, no system line ever mis-tagged.

## 1 · Why the first attempt failed · the correct design

The v0.39.0 attempt put a single **global** `g_guest_at_line_start` flag in `write_serial` and prefixed per-byte. On the shared serial, guest output (`write_serial`) and system trace (`printf`) interleave; a guest write without a trailing newline left the global flag desynced, so the prefix landed on the *next* (usually system) line and the headline guest output (`[st-hello] tcc-run OK`) went untagged. **22/26 tags were mis-attributed.** Reverted in v0.39.1.

**Confirmed:** ALL guest stdio reaches serial through exactly one path — `write_serial` (`src/lucas/handlers_fs.c`); `serial_putc`/`write_serial` are the only serial sinks there. So a fix localized to `write_serial` covers every guest-output path.

**Correct design — per-sotbox line buffering:** give each sotbox a small line buffer in `lucas_state_t`. `write_serial` appends the guest's bytes to that sotbox's buffer; on each `\n` (or when the buffer fills) it flushes the **whole accumulated line atomically** as `│guest:<pid>│ <line>\n` in a single uninterrupted burst (orch is single-threaded · no system `printf` can interleave mid-flush). Because the buffer is **per-sotbox** and flushed only on complete lines, (a) every guest line is correctly attributed to its sotbox, (b) the prefix can never precede a system line, and (c) partial/interleaved writes accumulate correctly. A trailing partial line (guest exits without `\n`) is flushed at `lucas_sys_exit_group`.

## 2 · Scope · Non-goals
### Scope
1. `src/lucas/state.h`: add `char guest_line[GUEST_LINE_MAX]; uint16_t guest_line_len;` to `lucas_state_t` (GUEST_LINE_MAX = 256).
2. `src/lucas/handlers_fs.c` (`write_serial`): accumulate per-sotbox; flush whole lines with `│guest:<pid>│ ` prefix; flush on buffer-full (emit with a `…` continuation marker so an over-long line is still bounded).
3. `src/lucas/handlers_fs.c` / the exit path: a `lucas_guest_line_flush(st)` helper called from `lucas_sys_exit_group` to emit any buffered partial line.
4. Gate `DEMO·guest-tag` rewritten to assert a **headline guest line is correctly prefixed** (e.g. `│guest:[0-9]+│ \[st-hello\] tcc-run OK`), and the existing guest-output gates (`TCC·run-output`, `LIBC·run-output`) still pass (substring match survives the prefix).
### Non-goals
- No second physical UART (single-serial environment); the tag is the separation mechanism.
- System trace (`printf` from orch/lucas/...) is unchanged and untagged — that is the contrast.

## 3 · Testing
- Build + fresh-image smoke: `DEMO·guest-tag` (a real guest line, prefixed) PASS; `TCC·run-output` / `LIBC·run-output` still PASS.
- **Eyeball (mandatory, per [[feedback_eyeball_observability_output]] — this is exactly the feature that bit us):** boot to a known log; confirm the headline guest lines (`[st-hello] tcc-run OK`, `[sp2-libc] hello from musl printf`) ARE prefixed, and that NO `[lucas]`/`[orch]` system line carries the prefix. Count: `│guest:` tags that wrap a `[lucas|orch|...]` token must be **0**.

## 4 · Phasing
~2 PRs: (1) per-sotbox buffer + flush + exit-flush + gate; (2) closure + tag `v0.41.0-guest-channel`.

## 5 · Risks
1. **Unflushed partial line** — guest exits/faults without `\n`. *Mitigation: flush in `lucas_sys_exit_group`; accept that a hard fault mid-line may drop ≤256 buffered bytes (cosmetic).*
2. **Buffer overflow** — a guest line > 256 bytes. *Mitigation: flush at capacity with a `…` marker, reset, continue.*
3. **Gate substring** — prefixed lines must still satisfy existing substring gates (they do — grep matches anywhere in the line). Verify by re-running the TCC/LIBC gates.
4. **Per-sotbox state size** — +258 bytes per `lucas_state_t` (× SOTBOX_MAX_SLOTS=8 ≈ 2 KB BSS). Negligible.
