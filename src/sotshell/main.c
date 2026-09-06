/* Native operator console: startup, input loops and command routing.
 * Root supplies borrowed service endpoints and separate UART capabilities.
 * Commands use the native operator IPC view; execute.c prepares each line,
 * commands_*.c implement the built-ins, and demo.c owns the scripted catalog. */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <sel4utils/process.h> /* SEL4UTILS_TCB_SLOT */
#include <orch/proto.h>
#include "parser.h"
#include "sotnano.h"

#include "console.h"
#include "execute.h"
#include "commands_services.h"
#include "commands_files.h"
#include "commands_process.h"
#include "commands_fixtures.h"
#include "commands_observe.h"
#include "commands_network.h"
#include "commands_system.h"
#include "demo.h"

static int cmd_interactive(seL4_CPtr orch_ep);
static int run_command(seL4_CPtr orch_ep, const char *line);

/* Entered on F12 from the canary shell. Check the console's F12 latch on
 * every input poll so another F12 can return control to the caller. */
static int
cmd_console_kbd(seL4_CPtr orch_ep)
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
				seL4_Yield();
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
cmd_interactive(seL4_CPtr orch_ep)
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

/* Native command dispatch; line preparation lives in execute.c. */
static int dispatch_command(seL4_CPtr orch_ep, const char *line);

static int
run_command(seL4_CPtr orch_ep, const char *line)
{
	return sotshell_execute(orch_ep, line, dispatch_command);
}

static int
dispatch_command(seL4_CPtr orch_ep, const char *line)
{
	/* Keep the historical 31-byte token limit and single-space delimiter. */
	char cmd[32];
	int i = 0;
	while (line[i] && line[i] != ' ' && i < 31) {
		cmd[i] = line[i];
		++i;
	}
	cmd[i] = '\0';
	const char *args = line[i] == ' ' ? line + i + 1 : "";
	int status;

	if (sotshell_process_dispatch(orch_ep, cmd, line, &status))
		return status;

	if (sotshell_fixtures_dispatch(orch_ep, cmd, &status))
		return status;

	if (strcmp(cmd, "clear") == 0) { /* ANSI clear screen + home cursor */
		printf("\033[2J\033[H");
		fflush(stdout);
		return 0;
	}

	if (strcmp(cmd, "help") == 0) {
		printf(
		    "commands: sotinfo, list, sotnet, promote <pid> <tier>, silence <pid>, synth <pid>, clear, kill <pid>, pwd, cd <path>, ls/dir <path>, cat <path>, install <path> <content>, mkdir <path>, rm <path>, tail <path>, grep <pattern> <path>, dns list, dns install <domain> <ip>, dns lookup <domain>, synth-trigger <ip> <port>, synth-install <ip> <port> <response_profile>, synth-queue, anomaly-log, tpm-pcrs, tpm-quote [<nonce_hex>], dump-heap <pid> <out_path>, quit\n");
		printf(
		    "  (filesystem rooted at '/': merged view — synthetic /etc,/bin · real Alpine /usr,/lib · writable /tmp · cd/pwd/relative paths work · any other command runs for REAL via busybox)\n");
		printf(
		    "  python [--pledge <T_*|\"promises\">] \"<code>\"  · run Python 3.12 in a fresh Tier 0 sotbox\n");
		printf(
		    "  shell [--trusted]         · interactive busybox sh -i.  --trusted = Tier-0e OPERATOR shell with REAL egress (pip install / python3 reach the internet); bare = Tier-2 canary (same as bbsh)\n");
		printf(
		    "  inject-script <path>      · check a sotfs script and launch Python in file mode (root paths map to /tmp)\n");
		printf(
		    "  tcc <args>                · trusted TinyCC with /usr/include and /usr/lib; static by default, -run for in-process execution\n");
		printf(
		    "  execmap-test              · SP1 PR 4 · spawn a trusted fixture that mmaps RWX + executes the writable page (exec OK)\n");
		printf(
		    "  anomaly-log              · dump in-orch ring of recent anomaly events\n");
		printf(
		    "  tpm-pcrs                  · read PCR 8/9/10 from the TPM (sotBoot measurement bank)\n");
		printf(
		    "  tpm-quote [<nonce>]       · request a TPM quote (signed PCR digest) over a hex nonce (default: deadbeef)\n");
		printf(
		    "  dump-heap <pid> <path>    · capture sotbox heap [brk_base,brk_top) to a sotfs file (sotGuard live-dump · ≤1 MiB)\n");
		printf(
		    "  simreboot                 · α · PR 7 · userspace-only reset cascade · 5-phase WAL CHECKPOINT + replay-apply\n");
		printf(
		    "  bbsh                      · launch an interactive busybox sh -i at Tier-2 (canary VFS) over the serial console · 'exit' to return\n");
		printf(
		    "  systemctl <action> [unit] · β · PR 5 · operator-driven sotinit query (list|status|start|stop)\n");
		printf(
		    "  cron <action> [timer]     · β · PR 9 · operator-driven sotcron query (list|now)\n");
		printf(
		    "  nano <path> (or edit)     · full-screen editor · arrows, ^O save, ^X exit, ^W search, ^K/^U cut, ^Z undo\n");
		return 0;
	}
	if ((strncmp(cmd, "nano", 4) == 0 &&
		(cmd[4] == ' ' || cmd[4] == '\0')) ||
	    (strncmp(cmd, "edit", 4) == 0 &&
		(cmd[4] == ' ' || cmd[4] == '\0'))) {
		const char *rest = args;
		while (*rest == ' ')
			++rest;
		if (!*rest) {
			printf("usage: nano <path>\n");
			return -1;
		}
		return sotnano_run(orch_ep, rest);
	}

	if (sotshell_system_dispatch(orch_ep, cmd, args, &status))
		return status;

	if (sotshell_network_dispatch(orch_ep, cmd, args, &status))
		return status;

	if (sotshell_observe_dispatch(orch_ep, cmd, args, &status))
		return status;

	if (sotshell_services_dispatch(cmd, args, &status))
		return status;

	if (sotshell_files_dispatch(orch_ep, cmd, args, &status))
		return status;

	/* Unmatched commands execute through BusyBox in an observed Tier-0 sotbox. */
	return sotshell_process_exec(orch_ep, line);
}

int
main(int argc, char *argv[])
{
	seL4_CPtr orch_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
	if (!orch_ep) {
		printf("[sotshell] FATAL · no orch EP cap provided\n");
		return 1;
	}

	/* Root delegates two single-port UART capabilities. */
	seL4_CPtr data_cap = (argc > 2) ? (seL4_CPtr)atol(argv[2]) : 0;
	seL4_CPtr lsr_cap = (argc > 5) ? (seL4_CPtr)atol(argv[5]) : 0;
	/* Missing services keep zero slots; cron retains its operator badge. */
	seL4_CPtr init_ep = (argc > 3) ? (seL4_CPtr)atol(argv[3]) : 0;
	seL4_CPtr cron_ep = (argc > 4) ? (seL4_CPtr)atol(argv[4]) : 0;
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
		seL4_MessageInfo_t qi = seL4_Call(orch_ep,
		    seL4_MessageInfo_new(ORCH_OP_QUERY_INTERACTIVE, 0, 0, 0));
		imode = (int)seL4_MessageInfo_get_label(qi);
		if (imode == 1) {
			printf(
			    "[sotshell] interactive boot · dropping into the busybox canary shell "
			    "(demo skipped · type commands; 'doom' to launch Doom; F12 = operator console)\n");
			/* The canary returns 3 on F12. Another F12 leaves the operator console
			 * and respawns the canary; a normal canary exit also respawns it. */
			for (;;) {
				int br = sotshell_process_canary_shell(orch_ep);
				if (br == 3) {
					int cr = cmd_console_kbd(orch_ep);
					if (cr == SOTSHELL_QUIT_SIGNAL) {
						sotshell_system_poweroff(
						    orch_ep);
						break;
					}
				}
			}
		} else if (imode == 2) {
			/* Serial operator boot skips the scripted demo. */
			cmd_interactive(orch_ep);
		}
	}
	if (imode != 0) { /* Interactive boot has already run its console. */
		sotshell_system_poweroff(orch_ep);
		seL4_TCB_Suspend(SEL4UTILS_TCB_SLOT);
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
			got_input = 1;
			break;
		}
		/* Sample the inbound watermark every 65,536 iterations. */
		if ((iter++ & 0xFFFF) == 0) {
			seL4_MessageInfo_t ni = seL4_Call(orch_ep,
			    seL4_MessageInfo_new(ORCH_OP_QUERY_NET, 0, 0, 0));
			uint32_t net = (seL4_MessageInfo_get_length(ni) >= 1)
			    ? (uint32_t)seL4_GetMR(0)
			    : 0;
			if (net != last_net) {
				last_net = net;
				countdown = IDLE_ACTIVE;
			}
		}
		if (--countdown <= 0)
			break;
		seL4_Yield();
	}

	if (got_input) {
		printf(
		    "[sotshell] interactive input detected · entering operator console\n");
		cmd_interactive(orch_ep);
	} else {
		/* Persist state and request ACPI poweroff after an unattended idle boot. */
		printf("[sotshell] network idle · clean poweroff\n");
		sotshell_system_poweroff(orch_ep);
	}

	/* sotShell is a sel4utils child: its TCB is SEL4UTILS_TCB_SLOT.
	 * The initial-thread capability slot belongs to a different layout. */
	seL4_TCB_Suspend(SEL4UTILS_TCB_SLOT);
	return 0;
}
