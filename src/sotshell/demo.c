/*
 * Headless demonstration catalog. See README.md for ordering constraints.
 * Owns static command strings; main.c owns execution, IPC and verdicts.
 */

#include "demo.h"

/* Keep NULL slots in LEAN: main.c reports positions in the complete catalog. */
#ifdef SOTOS_DEMO_FULL
#define FULL(s) (s)
#else
#define FULL(s) ((const char *)0)
#endif
/* Named gate scenarios prepend commands without changing the base catalog. */
static const char *const demo_commands[] = {
#include "demo-prefix.inc"
    /* daVE Hito 1a: a PE32+ x64 runs as an NT-ABI box and writes via
     * NtWriteFile.  NOT wrapped in FULL(): it is fast (a 1.5 KiB .exe with no
     * imports, two syscalls) and proves the second kernel personality boots.
     * First, so it lands well inside the headless boot window. */
    "dave",
    /* Run bounded memory/ABI probes before the slower graphical workloads. */
    FULL("mapfixed"),
    FULL("gnu"),
    FULL("glibc"),
    FULL("glibcdyn"),
    FULL("gitdemo"),
    FULL("sotctl sessions"),
    FULL("dpkg-install"),

    /* gtk3-widget-factory does not end by itself: it closes this catalog, with
     * the `kill` that ends it. */
    FULL("sdlspike"),
    FULL("doomwl"),
    FULL("gtkspike"),
    FULL("real-vfs"),

    /* PERSONA: pick the box identity from the operator console.  Exercised on
     * EVERY boot, there and back, because the path nobody runs is the one that
     * breaks (the name selector once resolved by initial, so Fedora was not
     * selectable and the only symptom was a box with the wrong identity).
     * Four lines: list, choose by name, reject an unknown name WITHOUT changing
     * anything, and return to the default without spelling it here. */
    "persona",
    "persona fedora",
    "persona noexiste",
    "persona default",

    /* Baseline VFS operations precede the deception and persistence scenarios. */
    "banner PHASE 1 · BASELINE (benign read · no promotion)",
    "cat /tmp/welcome",

    /* Keep the isolated benchmarks consecutive, before other allocations. */
    FULL("bench baseline"),
    FULL("bench sto_ops"),
    FULL("bench throughput"),
    FULL("bench sweep_cost"),

    /* Cheap timing/observability probes run in both build profiles. */
    "vdso-probe",
    "ubench-libc",
    "fastpath-probe",
    "sotinfo",
    "list",
    "promote 1 1",
    "sotinfo",
    "anomaly-log",
    "sotnet",
    "ls /tmp",
    "mkdir /tmp/operator-dir",
    "ls /tmp",
    "install /tmp/temp-file SCRATCH-DATA",
    "rm /tmp/temp-file",
    "ls /tmp",

    /* Emit forensic evidence before the long-running FULL workloads. */
    "antidbg",
    "privop",
    "sottrace graph",
    "banner PHASE 2 · FILESYSTEM + DECEPTION (canary bait · graded trust)",
    "tail /tmp/honey-readme.txt",
    "grep aws_access /tmp/honey-aws-creds",
    "dns list",
    "dns install operator-c2.example. 192.168.99.7",
    "dns list",

    /* This lookup must use a domain seeded by sotnet/dns.c. */
    "dns lookup cdn-edge-telemetry.net.",

    /* Install while the responder is idle, before triggering redirects. */
    "synth-install 203.0.113.7 8080 c2-ack",
    "synth-trigger 10.0.2.15 80",
    "synth-trigger 203.0.113.7 8080",
    "synth-queue",
    FULL("banner PHASE 3 · SUBSYSTEM SELF-TESTS"),
    FULL("procd-fork-test"),
    FULL("procd-exec-test"),
    FULL("procd-pthread-test"),
    FULL("procd-pg-test"),
    FULL("procd-cond-test"),
    FULL("procd-robust-test"),
    FULL("shellhook-test"),
    FULL("stage7-demo"),
    FULL("syscall-test"),
    FULL("anomaly-test"),
    FULL("ransomware-demo"),
    FULL("udp-send"),
    FULL("sottrace"),
    FULL("execmap-test"),
    FULL("tls-probe"),
    FULL("wayland-connect"),
    FULL("wayland-sync"),
    FULL("wayland-info"),
    FULL("wl-shm"),
    FULL("wl-capture"),

    /* Validate/soak before the slow tail; churn also exercises post-quota life. */
    FULL("validate"),
    FULL("soak"),
    FULL("fork-bomb"),
    FULL("churn"),
    FULL("hello-dyn"),
    FULL("hello-dyn2"),
    FULL("hello-ssl"),
    FULL("doom"),

    /* Keyboard-driven only; unattended boots must continue past this slot. */
    "bbsh-auto",

    /* Keep explicit freestanding flags; later builds use the musl sysroot. */
    FULL("banner PHASE 4 · IN-OS COMPILER (TCC · freestanding + musl-hosted)"),
    FULL("tcc -B/tmp -nostdlib -run /tmp/st-hello.c"),
    FULL("tcc -nostdlib -o /tmp/sp2-hello.elf /tmp/st-hello-emit.c"),
    FULL("run /tmp/sp2-hello.elf"),

    /* The following hosted compilation resolves TCC from the writable store. */
    FULL("bininstall tcc.bin tcc.bin"),
    FULL("tcc -o /tmp/hello-libc.elf /tmp/hello-libc.c"),
    FULL("run /tmp/hello-libc.elf"),

    /* Replay follows filesystem mutations so the WAL has records to restore. */
    FULL("banner PHASE 5 · PERSISTENCE + REBOOT (WAL · simreboot cascade)"),
    FULL("ls /tmp"),
    FULL("systemctl list"),
    FULL("simreboot"),
    FULL("ls /tmp"),
    FULL("python \"print('hello from python on sotOs · stdlib loaded')\""),

    /* Summarize incidents and re-read the baseline after the scripted activity. */
    "banner PHASE 6 · INCIDENT SUMMARY + INTEGRITY",
    "incident",
    "verify /tmp/welcome HOLA",
    "canary-read",

    /* Enable live draining for subsequent external probes; a snapshot is separate. */
    "sottrace on",
    "sottrace",
    FULL("churn"),

    /* A program that does not end by itself, used the way an operator would:
     * opened, left on screen, looked up in `list` and closed.  Without the
     * `kill`, whatever comes after it waits for ever; if the program died on
     * its own, `kill` says so and the step counts as failed. */
    FULL("gtk3-widget-factory"),
    FULL("sleep 20"),
    FULL("list"),
    FULL("kill 1"),
};
#undef FULL

size_t
sotshell_demo_count(void)
{
	return sizeof(demo_commands) / sizeof(demo_commands[0]);
}

const char *
sotshell_demo_command(size_t index)
{
	return index < sotshell_demo_count() ? demo_commands[index] : NULL;
}
