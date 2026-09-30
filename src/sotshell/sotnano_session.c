#include <sot/ipc.h>
/* Native editor session: chunked file IPC, terminal keys and save status.
 * Buffer, editing and terminal operations have separate implementation modules. */
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>

#include "console.h"
#include "sotnano_internal.h"

static void
sotnano_load(sotnano_editor_t *e)
{
    sot_msg_t _m = {0};
    uint64_t _len_info = 0;
	sotnano_gap_init(&e->gap);
	uint32_t off = 0;
	while (off < SOTNANO_BUF_MAX) {
		orch_sotfs_read_at_req_t req;
		memset(&req, 0, sizeof(req));
		strncpy(req.path, e->path, ORCH_SOTFS_PATH_MAX - 1);
		req.offset = off;
		req.max = ORCH_SOTFS_READ_AT_CHUNK;
		size_t nw = sizeof(req) / sizeof(sot_word_t);
		sot_word_t *src = (sot_word_t *)&req;
		sot_msg_init(&_m, 0);
		for (size_t i = 0; i < nw; ++i)
			sot_msg_set(&_m, i, (uint64_t)(src[i]));
		_m.label = ORCH_OP_SOTFS_READ_AT;
		_m.len = nw;
		sot_msg_call(e->orch_ep, &_m); _len_info = _m.len;
		orch_sotfs_read_at_reply_t rep;
		memset(&rep, 0, sizeof(rep));
		size_t rl = _len_info;
		size_t rn = sizeof(rep) / sizeof(sot_word_t);
		if (rl > rn)
			rl = rn;
		sot_word_t *dst = (sot_word_t *)&rep;
		for (size_t i = 0; i < rl; ++i)
			dst[i] = sot_msg_get(&_m, i);
		if (rep.rc < 0 || rep.len == 0)
			break; /* ENOENT or EOF */
		for (uint32_t i = 0; i < rep.len; ++i)
			if (sotnano_gap_insert(&e->gap, (char)rep.data[i]) < 0)
				break;
		off += rep.len;
		if (rep.len < ORCH_SOTFS_READ_AT_CHUNK)
			break; /* short read = EOF */
	}
	sotnano_gap_move_to(&e->gap, 0); /* cursor to top */
	e->dirty = 0;
}

static int
sotnano_save(sotnano_editor_t *e)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0;
	static char linear[SOTNANO_BUF_MAX];
	uint32_t total =
	    sotnano_gap_serialize(&e->gap, linear, SOTNANO_BUF_MAX);
	uint32_t off = 0;
	int truncate = 1;
	do {
		uint32_t n = total - off;
		if (n > ORCH_SOTFS_WRITE_AT_CHUNK)
			n = ORCH_SOTFS_WRITE_AT_CHUNK;
		orch_sotfs_write_at_req_t req;
		memset(&req, 0, sizeof(req));
		strncpy(req.path, e->path, ORCH_SOTFS_PATH_MAX - 1);
		req.offset = off;
		req.len = n;
		req.truncate = (uint8_t)truncate;
		if (n)
			memcpy(req.data, linear + off, n);
		size_t nw = sizeof(req) / sizeof(sot_word_t);
		sot_word_t *src = (sot_word_t *)&req;
		sot_msg_init(&_m, 0);
		for (size_t i = 0; i < nw; ++i)
			sot_msg_set(&_m, i, (uint64_t)(src[i]));
		_m.label = ORCH_OP_SOTFS_WRITE_AT;
		_m.len = nw;
		sot_msg_call(e->orch_ep, &_m);
		_lbl_info = _m.label;
		unsigned rc = _lbl_info;
		if (rc != 0)
			return -(int)rc;
		truncate = 0;
		off += n;
	} while (off < total);
	e->dirty = 0;
	return (int)total;
}

/* Surface the save result on the bottom status row · nano-style transient
 * message overwritten by the next sotnano_render.  Without this a failed
 * save is invisible and looks like success: -28 when the 32-inode sotfs
 * table is full, -22 on a relative path (no leading '/'), -2 when the
 * parent dir is missing, -13 on a Tier-2 mirror-dropped create. */
static void
sotnano_save_status(const sotnano_editor_t *e, int rc)
{
	const char *hint = "";
	if (rc == -28)
		hint = " · sotfs table full";
	else if (rc == -22)
		hint = " · bad path (need leading '/')";
	else if (rc == -2)
		hint = " · parent dir missing";
	else if (rc == -13)
		hint = " · permission denied";
	if (rc < 0)
		printf(
		    "\033[%d;1H\033[7m\033[K [ SAVE FAILED · rc=%d%s ] \033[0m",
		    e->rows,
		    rc,
		    hint);
	else
		printf(
		    "\033[%d;1H\033[7m\033[K [ Wrote %d bytes to %s ] \033[0m",
		    e->rows,
		    rc,
		    e->path);
	fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* sotnano_run · full key dispatch (cursor movement + edit).    */
/* Movement and edit operations are declared by sotnano.h. */
/* ------------------------------------------------------------------ */
int
sotnano_run(sot_cap_t orch_ep, const char *path)
{
	static sotnano_editor_t e;
	memset(&e, 0, sizeof(e));
	e.orch_ep = orch_ep;
	strncpy(
	    e.path, path && *path ? path : "/tmp/untitled", sizeof(e.path) - 1);
	sotnano_undo_reset(); /* discard prior undo snapshots */
	sotnano_load(&e);
	sotnano_probe_size(sotshell_console_getchar, &e.rows, &e.cols);
	printf("\033[?2004h"); /* enable bracketed paste */
	printf("\033[2J");
	sotnano_render(&e);

	int running = 1;
	while (running) {
		int c = sotshell_console_getchar();
		if (c == 0) {
			sot_Yield();
			continue;
		}

		if (c == 0x1B) { /* ESC · arrows/Home/End/Pg/paste */
			int b1 = 0;
			while ((b1 = sotshell_console_getchar()) == 0)
				sot_Yield();
			if (b1 != '[')
				continue;
			int b2 = 0;
			while ((b2 = sotshell_console_getchar()) == 0)
				sot_Yield();
			/* CSI parser.  If b2 is a digit, accumulate the
			 * full number and read the final byte; numeric-CSI ends in '~'
			 * (5~/6~ PgUp/PgDn · 200~/201~ bracketed-paste markers).  A
			 * non-digit b2 is a letter-CSI final byte (A/B/C/D/H/F) handled
			 * by the movement switch below.  Plain arrows therefore still
			 * dispatch correctly on terminals without bracketed paste. */
			int num = 0, fb = b2, got_num = 0;
			if (fb >= '0' && fb <= '9') {
				num = fb - '0';
				got_num = 1;
				int d;
				while ((d = sotshell_console_getchar()) == 0)
					sot_Yield();
				while (d >= '0' && d <= '9') {
					num =
					    sotnano_decimal_digit(num, d - '0');
					while (
					    (d = sotshell_console_getchar()) ==
					    0)
						sot_Yield();
				}
				fb = d; /* final byte after the digits */
			}
			if (got_num && fb == '~') {
				if (num == 200) { /* paste begin · no redraw */
					/* a paste is its own undo batch · end any open
					 * batch so the first pasted char snapshots the pre-paste
					 * state · Ctrl+Z then removes the whole block. */
					sotnano_undo_end_batch();
					e.paste_mode = 1;
				} else if (num ==
				    201) { /* paste end · single redraw */
					e.paste_mode = 0;
					sotnano_undo_end_batch(); /* close the paste batch */
					sotnano_render(&e);
				} else if (num ==
				    5) { /* PgUp · preserve redraw */
					sotnano_move_vert(&e, -(e.rows - 3));
					sotnano_undo_end_batch(); /* cursor move ends any edit batch */
					sotnano_render(&e);
				} else if (num ==
				    6) { /* PgDn · preserve redraw */
					sotnano_move_vert(&e, +(e.rows - 3));
					sotnano_undo_end_batch();
					sotnano_render(&e);
				}
				continue; /* numeric-CSI fully consumed */
			}
			/* letter-CSI · fb is a final byte (A/B/C/D/H/F) */
			switch (fb) {
			case 'A':
				sotnano_move_vert(&e, -1);
				break;
			case 'B':
				sotnano_move_vert(&e, +1);
				break;
			case 'C':
				sotnano_move_horiz(&e, +1);
				break;
			case 'D':
				sotnano_move_horiz(&e, -1);
				break;
			case 'H':
				sotnano_move_home(&e);
				break;
			case 'F':
				sotnano_move_end(&e);
				break;
			default:
				break;
			}
			sotnano_undo_end_batch(); /* cursor move ends edit batch */
		} else if (e.paste_mode) { /* inside bracketed paste */
			/* Defensive: only printable + newline.  Ignore other control
			 * bytes (the 201~ marker exits paste via the ESC path above).
			 * route through handle_key · the open paste batch
			 * (begun by sotnano_undo_begin_batch on the first char) means
			 * the whole paste shares one snapshot. */
			if (c == 0x0D || c == 0x0A || (c >= 0x20 && c < 0x7F))
				sotnano_handle_key(&e, c);
			/* no per-char render · single redraw on 201~ */
			continue;
		} else if (c == 0x0F) { /* Ctrl+O · save */
			int rc = sotnano_save(&e);
			sotnano_save_status(
			    &e, rc); /* surface result · was silently dropped */
			sotnano_undo_end_batch(); /* save ends edit batch */
		} else if (c == 0x18) { /* Ctrl+X */
			if (e.dirty) {
				printf(
				    "\033[%d;1H\033[7m\033[K Save modified buffer? (y/n/Esc) \033[0m",
				    e.rows);
				fflush(stdout);
				int k = 0;
				while ((k = sotshell_console_getchar()) == 0)
					sot_Yield();
				if (k == 'y' || k == 'Y') {
					int rc = sotnano_save(&e);
					/* On failure stay open so the buffer isn't lost silently. */
					if (rc < 0)
						sotnano_save_status(&e, rc);
					else
						running = 0;
				} else if (k == 'n' || k == 'N')
					running = 0;
				/* else cancel */
			} else
				running = 0;
		} else if (c == 0x0C) { /* Ctrl+L · re-probe + redraw */
			sotnano_probe_size(
			    sotshell_console_getchar, &e.rows, &e.cols);
			printf("\033[2J");
		} else if (c == 0x17) { /* Ctrl+W · search forward */
			sotnano_search_fwd(&e, sotshell_console_getchar);
			sotnano_undo_end_batch(); /* search ends edit batch */
		} else {
			/* pure edit keys (printable / Backspace / Enter /
			 * Ctrl+K cut / Ctrl+U uncut / Ctrl+Z undo) · routed through the
			 * IPC-free handler · undo batching lives inside it. */
			sotnano_handle_key(&e, c);
		}
		if (!e.paste_mode)
			sotnano_render(
			    &e); /* suppress per-char render mid-paste */
	}
	printf("\033[?2004l"); /* disable bracketed paste */
	printf(
	    "\033[2J\033[H\033[?25h"); /* clear · home · ensure cursor visible */
	fflush(stdout); /* flush so the shell prompt starts clean */
	return 0;
}
