# sotnano · full-screen text editor inside sotShell

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.29.0-sotnano`
> **Predecessor**: `v0.28.1-demo-bulletproof`

## 1 · Goals · Scope · Non-goals

### 1.1 Goal
A nano-style full-screen text editor that runs **inside sotShell** (the operator console), so the operator can write and edit real scripts/text files directly in sotOs — cursor movement with arrow keys, in-place insert/delete, paste blocks of code, search, undo, and save to sotfs. Files survive simreboot via the existing WAL.

### 1.2 Why this is feasible (key finding)
The raw-mode input path already exists:
- QEMU `-serial mon:stdio` puts the **host tty in raw mode** (`cfmakeraw`) automatically.
- `serial_getchar()` (`src/sotshell/main.c`) reads the UART byte-by-byte, non-blocking (LSR `0x3FD` bit 0, data `0x3F8`).
- `sotshell_readline` (`src/sotshell/readline.c`) is already a char-by-char line editor with ANSI escape parsing (arrows, Home, End), history, and manual redraw.

So the editor has everything it needs: char-by-char input + ANSI output, both proven working. sotShell runs in its own process (not a sotbox) so it has direct serial in/out + orch EP — no stdin-routing problem.

### 1.3 Scope (in v1)
- Gap-buffer text model (`char buf[8192]`)
- Full-screen render: title bar + text area + status bar
- Cursor movement (arrows, Home, End, PgUp/PgDn)
- Viewport scroll (documents larger than the screen)
- Insert / Backspace / Delete / Enter (line split) / Backspace-at-col-0 (line join)
- Dynamic screen-size probe (DSR `\e[6n`) with 80×24 fallback
- Ctrl+O save, Ctrl+X exit (with dirty-prompt), Ctrl+L redraw/re-probe
- Bracketed paste (clean code paste)
- Ctrl+K cut line / Ctrl+U uncut (paste line)
- Ctrl+W search (where-is)
- Ctrl+Z undo (snapshot ring)
- Chunked sotfs I/O: new `ORCH_OP_SOTFS_WRITE_AT` + `ORCH_OP_SOTFS_READ_AT` (files up to ~8 KB)
- Both `nano <path>` and `edit <path>` invoke sotnano; the line-based `edit` (#204) is removed

### 1.4 Non-goals (defer or skip)
- Horizontal scroll (long lines truncate with `>` marker in display; content preserved)
- Syntax highlighting
- Multiple buffers / split windows
- Regex search (plain substring only in v1)
- Replace (search-only in v1)
- Files > 8 KB (buffer is bounded; status warns "buffer full · save and split")
- Mouse support

---

## 2 · Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│ sotShell (operator process)                                      │
│                                                                  │
│  run_command: "nano <path>" | "edit <path>"  → sotnano_run()     │
│                                                                  │
│  ┌──────────────── src/sotshell/sotnano.c ──────────────────┐    │
│  │ gap buffer    · char buf[8192] + gap_start/gap_end        │    │
│  │ cursor/view   · gap_pos→(row,col), scroll_top             │    │
│  │ renderer      · ANSI title/text/status + cursor placement │    │
│  │ key dispatch  · serial_getchar loop · classify keys       │    │
│  │ screen probe  · DSR \e[6n + parse + 80×24 fallback        │    │
│  │ search/cut/undo · Ctrl+W / Ctrl+K,U / Ctrl+Z              │    │
│  │ sotfs I/O     · READ_AT load · WRITE_AT save (chunked)    │    │
│  └───────────────────────────────────────────────────────────┘   │
│                            │ seL4_Call (orch EP)                  │
└────────────────────────────┼─────────────────────────────────────┘
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│ orch · src/orch/main.c dispatcher                                │
│   ORCH_OP_SOTFS_WRITE_AT → lucas_sotfs_write_at(path,off,buf,len, │
│                                                  truncate)        │
│   ORCH_OP_SOTFS_READ_AT  → lucas_sotfs_read_at(path,off,buf,max)  │
└────────────────────────────┼─────────────────────────────────────┘
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│ lucas · src/lucas/backends_sotfs.c (in-orch sotfs library)       │
│   write_at: resolve inode · (truncate→size=0) · sotfs_file_write │
│             at offset · WAL-logged · → persists across simreboot  │
│   read_at:  resolve inode · sotfs_file_read at offset            │
└─────────────────────────────────────────────────────────────────┘
```

New module: `src/sotshell/sotnano.c` + `src/sotshell/sotnano.h`.
New orch ops in `include/orch/proto.h`, dispatched in `src/orch/main.c`, backed in `src/lucas/backends_sotfs.c`.

---

## 3 · Component design

### 3.1 Gap buffer (`sotnano.c`)

```c
#define SOTNANO_BUF_MAX  8192

typedef struct {
    char     buf[SOTNANO_BUF_MAX];
    uint32_t gap_start;   /* first byte of gap */
    uint32_t gap_end;     /* one past last byte of gap */
    /* text = buf[0..gap_start) + buf[gap_end..SOTNANO_BUF_MAX) */
} sotnano_gap_t;

/* logical text length = SOTNANO_BUF_MAX - (gap_end - gap_start) */
```

Operations:
- `gap_move_to(g, pos)` — memmove text across the gap so `gap_start == pos`
- `gap_insert(g, c)` — `buf[gap_start++] = c` (cursor is always at gap_start)
- `gap_delete_back(g)` — `if (gap_start>0) gap_start--`
- `gap_delete_fwd(g)` — `if (gap_end<MAX) gap_end++`
- `gap_len(g)` — logical length
- `gap_char_at(g, logical_idx)` — random read for rendering
- `gap_serialize(g, out, max)` — flatten to linear bytes for save

### 3.2 Cursor / viewport mapping

Cursor lives at `gap_start` (logical position). To render we need `(row, col)`:
```c
/* scan logical text [0..gap_start), counting '\n' → row; chars since last '\n' → col */
void gap_cursor_rowcol(sotnano_gap_t *g, int *row, int *col);
```
`scroll_top` (first visible row) adjusts so the cursor row stays in `[scroll_top, scroll_top + text_rows)`. Scanning 8 KB per redraw is negligible.

### 3.3 Renderer

```c
void sotnano_render(editor_t *e);
```
- Move cursor home `\e[H`, clear `\e[2J` (or smart line-clear `\e[K` per row to reduce flicker)
- Row 1: title bar — `sotnano · <path> · <N> lines · [modified]?` (reverse video `\e[7m`)
- Rows 2..(rows-1): text lines from `scroll_top`; lines past EOF show `~`; long lines truncate at `cols-1` with `>` marker
- Row `rows`: status bar — keybinding hints, or transient message (save result, search prompt)
- Final: position hardware cursor at the cursor's screen `(row,col)` with `\e[r;cH`

### 3.4 Key dispatch loop

```c
while (running) {
    int c = serial_getchar();
    if (c == 0) { seL4_Yield(); continue; }
    switch (classify(c)) {
        case PRINTABLE:    gap_insert(c); dirty=1; break;
        case BACKSPACE:    /* 0x7F or 0x08 */ handle_backspace(); break;
        case ENTER:        /* 0x0D or 0x0A */ gap_insert('\n'); break;
        case ESC:          parse_escape();  /* arrows/Home/End/Pg/paste */ break;
        case CTRL_O:       save(); break;
        case CTRL_X:       request_exit(); break;
        case CTRL_K:       cut_line(); break;
        case CTRL_U:       uncut_line(); break;
        case CTRL_W:       search_prompt(); break;
        case CTRL_Z:       undo_pop(); break;
        case CTRL_L:       probe_screen(); break;
    }
    if (!paste_mode) sotnano_render(e);   /* batch during paste */
}
```

Control-key constants: Ctrl+O=0x0F, Ctrl+X=0x18, Ctrl+K=0x0B, Ctrl+U=0x15, Ctrl+W=0x17, Ctrl+Z=0x1A, Ctrl+L=0x0C.

### 3.5 Screen-size probe (DSR)

```c
void sotnano_probe_size(int *rows, int *cols) {
    printf("\e[999;999H\e[6n"); fflush(stdout);
    /* read reply "\e[<rows>;<cols>R" with ~100ms (poll-count) timeout */
    /* parse digits; on timeout or parse-fail → *rows=24, *cols=80 */
}
```
Re-invoked on Ctrl+L so terminal resizes are picked up.

### 3.6 Bracketed paste

On entry: `printf("\e[?2004h")` (enable). On exit: `printf("\e[?2004l")` (disable).
The escape parser recognizes `\e[200~` (paste-begin → `paste_mode=1`, suppress per-char redraw) and `\e[201~` (paste-end → `paste_mode=0`, single redraw). During paste, control chars in the stream are inserted literally except they're filtered to printable+newline (defensive). Terminals without bracketed paste send raw chars — still works, just per-char redraw (slower but correct).

### 3.7 Cut / paste line

```c
static char g_cutbuf[SOTNANO_LINE_HINT];  /* last cut line, no newline */
```
- Ctrl+K: copy current logical line (no trailing `\n`) to `g_cutbuf`, delete it from buffer (including its `\n`)
- Ctrl+U: insert `g_cutbuf` + `\n` at cursor

### 3.8 Search (Ctrl+W)

Status bar becomes a mini-prompt: `Search: ` — read a line via a small inline reader (reuse the escape-aware char loop, Enter terminates, ESC cancels). Substring scan forward from cursor; on match, move gap there and scroll-to-match; on no match, status `"not found"`. `g_last_search` remembered (future Ctrl+W+Enter = repeat, optional).

### 3.9 Undo (Ctrl+Z)

Snapshot ring of `SOTNANO_UNDO_DEPTH = 8` entries. Each entry is a compact snapshot: `{ char text[8192]; uint32_t len; uint32_t cursor; }`. Pushed on each *edit batch boundary* (before a burst of inserts/deletes — i.e., on the first edit after a non-edit action, and at paste boundaries) to avoid one-snapshot-per-char. Ctrl+Z pops and restores. 8 × ~8 KB = 64 KB static — acceptable.

### 3.10 sotfs I/O · new orch ops

`include/orch/proto.h`:
```c
#define ORCH_OP_SOTFS_WRITE_AT 26
#define ORCH_OP_SOTFS_READ_AT  27

#define ORCH_SOTFS_WRITE_AT_CHUNK 256
typedef struct {
    char     path[ORCH_SOTFS_PATH_MAX];   /* 128 */
    uint32_t offset;
    uint32_t len;
    uint8_t  truncate;                     /* 1 on first chunk → reset file to 0 first */
    uint8_t  _pad[3];
    uint8_t  data[ORCH_SOTFS_WRITE_AT_CHUNK];
} orch_sotfs_write_at_req_t;               /* reply: label = rc (0 ok) */

#define ORCH_SOTFS_READ_AT_CHUNK 512
typedef struct {
    char     path[ORCH_SOTFS_PATH_MAX];
    uint32_t offset;
    uint32_t max;
} orch_sotfs_read_at_req_t;
typedef struct {
    int32_t  rc;       /* <0 error (e.g. -ENOENT); >=0 = bytes read */
    uint32_t len;
    uint8_t  data[ORCH_SOTFS_READ_AT_CHUNK];
} orch_sotfs_read_at_reply_t;
```

`src/lucas/backends_sotfs.c`:
```c
int lucas_sotfs_write_at(const char *path, uint32_t off, const uint8_t *data,
                         uint32_t len, int truncate);
int lucas_sotfs_read_at (const char *path, uint32_t off, uint8_t *out, uint32_t max);
```
- write_at: resolve inode (create if missing on truncate+off==0); if `truncate`, reset inode size to 0; `sotfs_rewrite_write` at offset; WAL-log (so it persists + replays through simreboot). Tier-2 F_persistence override already in place from γ if a sensitive path is hit (no special-casing needed here).
- read_at: resolve inode; `sotfs_file_read` at offset into `out`; return bytes read or `-ENOENT`.

Both honor the same in-orch sotfs graph (`backends_sotfs_get_graph()`).

### 3.11 IPC sizing sanity

`orch_sotfs_write_at_req_t` = 128 + 4 + 4 + 4 + 256 = 396 bytes = 50 seL4_Words. `orch_sotfs_read_at_reply_t` = 4 + 4 + 512 = 520 bytes = 65 words. Both under the seL4 ~120-word MR ceiling. Verify with `_Static_assert(sizeof(...) <= 120*sizeof(seL4_Word))`.

---

## 4 · Data flow

### 4.1 Load
```
nano /tmp/x.py
→ sotnano_run(orch_ep, "/tmp/x.py")
→ off=0; loop: READ_AT(path, off, 512) → append to gap buffer; off += len
   until len==0 or rc<0 (rc<0 on first read = new empty file)
→ probe_screen()
→ enable bracketed paste
→ render
→ key loop
```

### 4.2 Save (Ctrl+O)
```
gap_serialize(g, linear, &total)
off=0; truncate=1
while off < total:
    n = min(256, total-off)
    WRITE_AT(path, off, linear+off, n, truncate)
    truncate=0; off += n
status "saved <total> bytes to <path>"; dirty=0
```
(If `total==0`, a single `WRITE_AT(path, 0, "", 0, truncate=1)` truncates to empty.)

### 4.3 Exit (Ctrl+X)
```
if dirty: status "Save modified buffer? (y/n/Esc)"; read one key
   y → save(); exit
   n → exit (discard)
   Esc/other → cancel, back to edit
else: exit
On exit: disable bracketed paste (\e[?2004l), clear screen, restore shell prompt
```

---

## 5 · Error handling

| Case | Behavior |
|------|----------|
| READ_AT on missing file | start empty buffer (new file) |
| Buffer would exceed 8192 B | reject insert; status "buffer full · save and split" |
| WRITE_AT fails (rc != 0) | status "save failed rc=N"; keep dirty flag set |
| DSR probe timeout / parse fail | fallback 80×24 |
| Line wider than `cols` | display truncates at `cols-1` with `>`; full content preserved in buffer |
| Paste larger than remaining buffer | insert until full, then reject rest with status warning |
| Undo with empty ring | status "nothing to undo" |

---

## 6 · Testing

### 6.1 Unit test · gap buffer
New fixture `src/test/sotOs-sotnano-unit/` (mirror `sotOs-procd-unit`):
- insert/delete_back/delete_fwd at various gap positions
- gap_move_to correctness (text integrity after moves)
- serialize round-trip (insert a known string, serialize, compare)
- cursor_rowcol on multi-line content
Prints `[sotnano-unit] ALL PASS`.

### 6.2 Headless selftest · key dispatch
`sotnano-selftest` sotShell command (or compile-time hook) drives a synthetic keystroke array through the dispatch (no real terminal), then asserts the serialized buffer equals an expected string. Covers: type text, Enter, arrows, backspace, Ctrl+K/U, paste markers. Emits `[sotnano-selftest] PASS`.

### 6.3 Manual gate (operator)
```
sotos> nano /tmp/demo.py
  → type a multi-line Python function
  → paste a block (verify clean, no per-char garbage)
  → Ctrl+W search a token (verify jump)
  → Ctrl+K / Ctrl+U move a line
  → Ctrl+Z undo
  → Ctrl+O save
  → Ctrl+X exit
sotos> cat /tmp/demo.py        # content matches
sotos> inject-script /tmp/demo.py   # runs in Python
sotos> simreboot
sotos> cat /tmp/demo.py        # survived reboot
```

### 6.4 Baseline
L1-L8 smoke 33/47 + smoke-procd PASS baseline preserved at every PR. simreboot 10/10 stress must hold (WRITE_AT adds WAL records — verify torn=0).

---

## 7 · Phasing · 11 PRs

| PR | Component | LOC est. |
|----|-----------|----------|
| 1 | orch op WRITE_AT + READ_AT + lucas backend + _Static_assert | ~150 |
| 2 | gap buffer + `sotOs-sotnano-unit` test | ~180 |
| 3 | screen probe (DSR) + fallback | ~60 |
| 4 | renderer (title/text/status + cursor placement + scroll) | ~150 |
| 5 | core key dispatch (printable/backspace/enter/arrows/Home/End/PgUp/Dn) | ~150 |
| 6 | chunked save/load wired to gap buffer | ~90 |
| 7 | bracketed paste | ~60 |
| 8 | cut/paste line (Ctrl+K / Ctrl+U) | ~50 |
| 9 | search (Ctrl+W) + mini-prompt | ~90 |
| 10 | undo (Ctrl+Z) snapshot ring + selftest | ~130 |
| 11 | wire nano/edit verbs · delete line-based edit · help text · closure · tag | ~60 |

**Total**: ~1170 LOC across 11 PRs. Stack + super-PR pattern (same as procd/persistence/init-cron/f-persistence).

---

## 8 · Open questions (defer to v2)

- Horizontal scroll for long lines (today: truncate-with-marker)
- Search-and-replace (today: search-only)
- Repeat-search (Ctrl+W then Enter)
- Files > 8 KB (today: bounded buffer)
- Goto-line (Ctrl+/ in nano)
- The stdin-routing work needed for a real interactive Python REPL is a *separate* future project — sotnano does not need it (it runs in sotShell, not a sotbox), but the same DSR/raw-input infrastructure built here informs it.

## 9 · Closure criteria

- All 11 PRs land via super-PR (mirror prior releases)
- `nano <path>` and `edit <path>` both open sotnano; line-based edit removed
- gap-buffer unit test + selftest green
- Manual gate passes (type/paste/search/cut/undo/save/reopen/simreboot-survive)
- L1-L8 33/47 + smoke-procd baseline preserved
- Tag `v0.29.0-sotnano`
