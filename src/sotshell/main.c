/* Native operator console: startup, input loops and command routing.
 * Root supplies borrowed service endpoints and separate UART capabilities.
 * Commands use the native operator IPC view; execute.c prepares each line,
 * commands_*.c implement the built-ins, and demo.c owns the scripted catalog. */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sot/types.h>
#include <sot/ipc.h>
#include <sot/cspace.h>       /* SOT_CS_TCB */
#include <orch/proto.h>
#include "parser.h"

#include "console.h"
#include "execute.h"
#include "dispatch.h"
#include "commands_services.h"
#include "commands_files.h"
#include "commands_process.h"
#include "commands_system.h"
#include "commands_deception.h"
#include "demo.h"

static int cmd_interactive(sot_cap_t orch_ep);
static int run_command(sot_cap_t orch_ep, const char *line);

/* Entered on F12 from the canary shell. Check the console's F12 latch on
 * every input poll so another F12 can return control to the caller. */
static int
cmd_console_kbd(sot_cap_t orch_ep)
{
	sotshell_console_set_keyboard(true);
	/* Wipe the stale canary-shell frame from the window (console_fb parses ANSI). */
	printf("\033[2J\033[H");
	fflush(stdout);
	printf("\n");
	printf(
	    "================================================================\n");
	printf(
	    "  sotOs OPERATOR CONSOLE - the TRUTH view (deception is off)\n");
	printf(
	    "  commands: watch sottrace list sotinfo sotnet ls cat doom python ...\n");
	printf(
	    "  'watch' = live DECEPTION MONITOR (see the attacker in real time)\n");
	printf("  press F12 to return to the attacker canary shell\n");
	printf(
	    "================================================================\n");
	char buf[128];
	int ret = 0;
	for (;;) {
		printf("sotos:%s# ", sotshell_files_cwd());
		/* Flush the block-buffered prompt before polling input. */
		fflush(stdout);
		size_t pos = 0;
		for (;;) {
			if (sotshell_console_f12_pending()) {
				printf("\n");
				goto done;
			} /* F12 → back to canary shell */
			int c = sotshell_console_getchar();
			if (sotshell_console_f12_pending()) {
				printf("\n");
				goto done;
			}
			if (c == 0) {
				sot_yield();
				continue;
			}
			if (c == '\r' || c == '\n') {
				printf("\n");
				fflush(stdout);
				buf[pos] = '\0';
				break;
			}
			if (c == '\b' || c == 0x7F) {
				if (pos > 0) {
					pos--;
					printf("\b \b");
					fflush(stdout);
				}
				continue;
			}
			if (c >= 0x20 && c < 0x7F && pos < sizeof(buf) - 1) {
				buf[pos++] = (char)c;
				printf("%c", c);
				fflush(
				    stdout); /* Flush each echoed character. */
			}
		}
		if (buf[0] == '\0')
			continue;
		int rc = run_command(orch_ep, buf);
		if (rc == SOTSHELL_QUIT_SIGNAL) {
			ret = SOTSHELL_QUIT_SIGNAL;
			goto done;
		}
	}
done:
	sotshell_console_set_keyboard(false);
	return ret;
}

/* Serial operator input loop. */
static int
cmd_interactive(sot_cap_t orch_ep)
{
	printf("\nsotOs operator console · type 'help' or 'quit'\n");
	if (!sotshell_console_has_uart_data()) {
		printf(
		    "[sotshell] WARNING · no IO_Port cap · serial input disabled\n");
	}
	char buf[128];
	while (1) {
		printf("sotos:%s> ", sotshell_files_cwd());
		/* Raw UART polling does not flush libc output. */
		fflush(stdout);
		int len = sotshell_console_read_line(buf, sizeof(buf));
		if (len < 0)
			return -1;
		if (buf[0] == '\0')
			continue;
		int rc = run_command(orch_ep, buf);
		if (rc == SOTSHELL_QUIT_SIGNAL) {
			printf("[sotshell] exiting interactive mode\n");
			break;
		}
		/* Command errors leave the console available; only the quit signal exits. */
	}
	return 0;
}

static int
run_command(sot_cap_t orch_ep, const char *line)
{
	return sotshell_execute(orch_ep, line, sotshell_dispatch);
}

int
main(int argc, char *argv[])
{
    sot_msg_t _m = {0};
    uint64_t _len_ni = 0;
    uint64_t _lbl_qi = 0;
	sot_cap_t orch_ep = (argc > 1) ? (sot_cap_t)atol(argv[1]) : 0;
	if (!orch_ep) {
		printf("[sotshell] FATAL · no orch EP cap provided\n");
		return 1;
	}

	/* Root delegates two single-port UART capabilities. */
	sot_cap_t data_cap = (argc > 2) ? (sot_cap_t)atol(argv[2]) : 0;
	sot_cap_t lsr_cap = (argc > 5) ? (sot_cap_t)atol(argv[5]) : 0;
	/* Missing services keep zero slots; cron retains its operator badge. */
	sot_cap_t init_ep = (argc > 3) ? (sot_cap_t)atol(argv[3]) : 0;
	sot_cap_t cron_ep = (argc > 4) ? (sot_cap_t)atol(argv[4]) : 0;
	sotshell_services_init(init_ep, cron_ep);
	sotshell_parser_init(orch_ep);
	sotshell_console_init(orch_ep, data_cap, lsr_cap);

	printf("\n");
	printf("======================================================\n");
	printf("  sotShell · operator console · L4-Phase-C v2\n");
	printf("======================================================\n\n");

	/* A keyboard selects the canary shell with F12 access to the operator
	 * console. Serial operator mode skips the demo; headless mode runs it. */
	int imode = 0;
	{
		sot_msg_init(&_m, 0);
		_m.label = ORCH_OP_QUERY_INTERACTIVE;
		_m.len = 0;
		sot_msg_call(orch_ep, &_m);
		_lbl_qi = _m.label;
		imode = (int)_lbl_qi;
		if (imode == 1) {
			/* THE ADMINISTRATOR FIRST.  Before any shell the operator sees
			 * THEIR console: login + deception panel (features, services,
			 * persona).  Only once the session is armed (or skipped) do the
			 * shells appear; the attacker's Alpine shell is never the first
			 * thing on screen.  The panel runs ONCE here (not inside
			 * cmd_console_kbd) so each F12 round trip does not ask for login
			 * again. */
			printf(
			    "[sotshell] interactive boot · consola del OPERADOR primero "
			    "(login + panel de deception · F12 alterna con la vista del atacante)\n");
			sotshell_console_set_keyboard(true); /* GTK keyboard for the login/panel */
			int entered = sotshell_deception_startup(orch_ep);
			sotshell_console_set_keyboard(false);
			if (!entered) { /* failed login: the session is not opened */
				printf("[sotshell] sin acceso · apagando\n");
				sotshell_system_poweroff(orch_ep);
			} else {
				/* F12 toggle: operator (the truth) <-> canary shell (what the
				 * attacker sees).  The OPERATOR now comes first in the cycle.
				 * The canary returns 3 on F12; a normal canary exit also
				 * respawns the operator console. */
				for (;;) {
					int cr = cmd_console_kbd(orch_ep);
					if (cr == SOTSHELL_QUIT_SIGNAL) {
						sotshell_system_poweroff(orch_ep);
						break;
					}
					(void)sotshell_process_canary_shell(orch_ep);
				}
			}
		} else if (imode == 2) {
			/* Serial operator boot skips the scripted demo and banners.  As
			 * above, the ADMIN comes first: login + panel once, then the
			 * serial operator console.  Only when serial input exists (without
			 * it the login cannot even be typed: do not hang a keyboardless
			 * boot). */
			if (sotshell_console_has_uart_data() &&
			    !sotshell_deception_startup(orch_ep))
				printf("[sotshell] sin acceso · consola cerrada\n");
			else
				cmd_interactive(orch_ep);
		}
	}
	if (imode != 0) { /* Interactive boot has already run its console. */
		sotshell_system_poweroff(orch_ep);
		(void)sot_obj(SOT_OBJ_TCB_SUSPEND, SOT_CS_TCB, 0, 0, 0);
		return 0;
	}

	const size_t demo_count = sotshell_demo_count();
	int demo_failed = 0;
	for (size_t i = 0; i < demo_count; ++i) {
		/* These command prefixes print their own banner; echo all others here. */
		const char *dcmd = sotshell_demo_command(i);
		if (!dcmd)
			continue; /* FULL-only entry omitted in a LEAN build. */
		if (strncmp(dcmd, "sotinfo", 7) != 0 &&
		    strncmp(dcmd, "list", 4) != 0 &&
		    strncmp(dcmd, "sotnet", 6) != 0 &&
		    strncmp(dcmd, "ls", 2) != 0 &&
		    strncmp(dcmd, "mkdir", 5) != 0 &&
		    strncmp(dcmd, "rm", 2) != 0 &&
		    strncmp(dcmd, "tail", 4) != 0 &&
		    strncmp(dcmd, "grep", 4) != 0 &&
		    strncmp(dcmd, "install", 5) != 0 &&
		    strncmp(dcmd, "cat", 3) != 0 &&
		    strncmp(dcmd, "dns", 3) != 0 &&
		    strncmp(dcmd, "banner", 6) != 0 &&
		    strncmp(dcmd, "bench", 5) != 0 &&
		    strncmp(dcmd, "anomaly-log", 12) != 0) {
			printf("sotos> %s\n", dcmd);
		}
		int ret = run_command(orch_ep, dcmd);
		/* Only the quit signal ends the catalog. Count and report negative
		 * results while continuing the remaining entries; positive results keep
		 * their historical command-specific meaning. */
		if (ret == SOTSHELL_QUIT_SIGNAL)
			break;
		if (ret < 0) {
			demo_failed++;
			printf(
			    "[demo] paso %zu/%zu FALLO (rc=%d) · %s · la bateria sigue\n",
			    i + 1,
			    demo_count,
			    ret,
			    dcmd);
		}
	}
	if (demo_failed)
		printf(
		    "[demo] %d paso(s) del guion fallaron · el resto corrio igual\n",
		    demo_failed);

		/* FULL persistence gates exercise ten checkpoint/replay cycles.
		 * LEAN builds omit this stress loop. */
#ifdef SOTOS_DEMO_FULL
	for (int i = 0; i < 10; i++) {
		printf("[demo] stress simreboot %d/10\n", i + 1);
		sotshell_system_simreboot(orch_ep);
	}
#endif

	/* Historical demo summary; individual gate evidence determines coverage. */
	printf("\n═══ DEMO COMPLETE · what was demonstrated ═══\n");
	printf(
	    "  • in-OS compile + run (TCC · freestanding -run + musl-hosted ELF)\n");
	printf(
	    "  • writable on-disk binstore · updatable TCC · persists across simreboot\n");
	printf(
	    "  • deception bait (SYNTHETIC canaries) + graded trust (T0→T1→T2)\n");
	printf("  • WAL persistence + replay across the simreboot cascade\n");
	printf("  • zombie reaper · evict-oldest · never loses an exit\n");
	printf(
	    "  NOT claimed: no real exploit, no external network egress (synth-\n");
	printf(
	    "  redirected to canary), simreboot teardown is scope-reduced (banner-only\n");
	printf("  Phases 2-4 · root owns the peer TCBs).\n");
	printf("[sotshell] demo done · L4-Phase-C v2 complete\n");

	/* After the demo, input opens the operator console; inactivity powers off. */
	printf(
	    "[sotshell] scripted demo complete · idle-poweroff (stays alive while probed)...\n");
	/* An advancing inbound connection count extends the idle window so
	 * multi-connection probes can finish. These are yield-loop budgets,
	 * not wall-clock deadlines; elapsed time depends on the host. */
	const long IDLE_BASE = 5000000L; /* Initial yield-loop budget. */
	const long IDLE_ACTIVE =
	    30000000L; /* Budget renewed by inbound connections. */
	long countdown = IDLE_BASE;
	uint32_t last_net = 0;
	long iter = 0;
	int got_input = 0;
	for (;;) {
		int c = sotshell_console_getchar();
		if (c > 0) {
			/* El byte se DEVUELVE al canal · este loop lo leyo solo para saber
			 * que hay alguien tecleando, y el que lo necesita es el login de
			 * operador que viene justo despues.  Sin esto el login recibia
			 * `otdeception` en vez de `sotdeception` y cerraba la consola a los
			 * tres intentos; los gates no lo veian porque arrancan con dos
			 * `-serial` (imode=2) y ese camino no pasa por aca. */
			sotshell_console_ungetchar(c);
			got_input = 1;
			break;
		}
		/* Sample the inbound watermark every 65,536 iterations. */
		if ((iter++ & 0xFFFF) == 0) {
			sot_msg_init(&_m, 0);
			_m.label = ORCH_OP_QUERY_NET;
			_m.len = 0;
			sot_msg_call(orch_ep, &_m); _len_ni = _m.len;
			uint32_t net = (_len_ni >= 1)
			    ? (uint32_t)sot_msg_get(&_m, 0)
			    : 0;
			if (net != last_net) {
				last_net = net;
				countdown = IDLE_ACTIVE;
			}
		}
		if (--countdown <= 0)
			break;
		sot_yield();
	}

	if (got_input) {
		printf(
		    "[sotshell] interactive input detected · login del operador primero\n");
		if (sotshell_deception_startup(orch_ep))
			cmd_interactive(orch_ep);
		else
			printf("[sotshell] sin acceso · consola cerrada\n");
	} else {
		/* Persist state and request ACPI poweroff after an unattended idle boot. */
		printf("[sotshell] network idle · clean poweroff\n");
		sotshell_system_poweroff(orch_ep);
	}

	/* sotShell is a spawned child: its TCB is SOT_CS_TCB.
	 * The initial-thread capability slot belongs to a different layout. */
	(void)sot_obj(SOT_OBJ_TCB_SUSPEND, SOT_CS_TCB, 0, 0, 0);
	return 0;
}
