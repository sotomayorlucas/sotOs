#!/usr/bin/env python3
"""Execute the production zombie/wakeup functions with mocked seL4 transport.

The queue and waiter selection are real C from sotbox_table.c; only register
IPC, reply caps and the procd transport are replaced for a host execution.
"""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
source = (ROOT / 'src/orch/sotbox_table.c').read_text(encoding='utf-8')


def function(name):
    match = re.search(r'(?:static )?(?:int|void|bool|uint32_t) ' + name + r'\([^;]*?\)\s*\{', source)
    assert match, name
    start = match.end() - 1
    depth = 0
    for end in range(start, len(source)):
        depth += (source[end] == '{') - (source[end] == '}')
        if depth == 0:
            return source[match.start():end + 1]
    raise AssertionError(name)


queue = re.search(r'static struct \{ int pid;.*?g_zombies\[MAX_ZOMBIES\];',
                  source, re.S).group()
header = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define SOTBOX_MAX_SLOTS 8
#define MAX_ZOMBIES 32
#define PROCD_MAX_PROCS 256
#define SOTBOX_STATE_RUNNING 0
#define SOTBOX_STATE_WAITING_FOR_CHILD 1
typedef unsigned long seL4_CPtr;
typedef struct { uint64_t rax, rip, rcx, r11, rflags; } seL4_UserContext;
typedef struct {
    int synthetic_pid, state, fork_attempts;
    uint32_t proc_id, procd_slot, parent_proc_id;
    int64_t waiting_for_pid;
    uintptr_t waiting_status_vaddr;
    seL4_CPtr waiting_parked_tcb, client_tcb, waiting_reply_cap;
} lucas_state_t;
typedef struct { uint32_t synthetic_pid; int valid; } lucas_proc_view_t;
static lucas_state_t *g_slots[SOTBOX_MAX_SLOTS];
static uint64_t g_zombie_seq, g_zombies_evicted;
static struct { uint32_t pid, display; } g_procd_displays[PROCD_MAX_PROCS];
static int sends, pd_which;
static uint32_t pd_identity = 7777;
static seL4_UserContext written;
static int lucas_copy_to_client(lucas_state_t *st, uintptr_t p, const void *v, size_t n)
{ (void)st; memcpy((void *)p, v, n); return 0; }
static int seL4_TCB_ReadRegisters(seL4_CPtr t, bool s, int a, int b, seL4_UserContext *r)
{ (void)t; (void)s; (void)a; (void)b; *r = (seL4_UserContext){.rip=100}; return 0; }
static void seL4_TCB_WriteRegisters(seL4_CPtr t, bool s, int a, int b, seL4_UserContext *r)
{ (void)t; (void)s; (void)a; (void)b; written = *r; }
static int seL4_MessageInfo_new(int a, int b, int c, int d)
{ (void)a; (void)b; (void)c; (void)d; return 0; }
static void seL4_Send(seL4_CPtr c, int m) { (void)c; (void)m; ++sends; }
static void sotbox_drop_waiting_reply_cap(lucas_state_t *s) { s->waiting_reply_cap = 0; }
static void sotbox_set_state(lucas_state_t *s, int state) { s->state = state; }
static int lucas_proct_load(uint32_t slot, lucas_proc_view_t *v)
{ assert(slot == 12); *v = (lucas_proc_view_t){pd_identity, 1}; return 0; }
int orch_procd_wait(uint32_t slot, int32_t which, int32_t options, int32_t *pid, int32_t *status)
{ assert(slot == 10 && options == 1); pd_which = which; *pid = which; *status = 7 << 8; return which; }
'''
body = '\n'.join(function(name) for name in
                 ('zombie_put', 'zombie_display_for_procd', 'zombie_owned_by',
                  'sotbox_reap_x', 'sotbox_has_children', 'sotbox_try_wakeup_waiter_x'))
tests = r'''
static void blocked_wait(int want) {
    memset(g_zombies, 0, sizeof(g_zombies));
    memset(g_slots, 0, sizeof(g_slots));
    sends = pd_which = 0;
    int status = -1, code = -1, display = -1;
    lucas_state_t p = {.synthetic_pid=1, .proc_id=1, .procd_slot=10,
        .state=SOTBOX_STATE_WAITING_FOR_CHILD, .waiting_for_pid=want,
        .waiting_reply_cap=99, .waiting_status_vaddr=(uintptr_t)&status, .fork_attempts=2};
    lucas_state_t c = {.synthetic_pid=2, .proc_id=42, .procd_slot=12, .parent_proc_id=1};
    g_slots[0] = &p; g_slots[1] = &c;
    zombie_put(2, 42, 1042, 7, 1);
    assert(zombie_display_for_procd(12) == 1042);
    c.proc_id = 43;
    zombie_put(2, 43, 1043, 9, 1); /* same slot, different process */
    assert(sotbox_try_wakeup_waiter_x(2, 42, 1042, 7, 1) == 1);
    assert(sends == 1 && status == (7 << 8) && written.rax == 1042);
    assert(written.rip == 102 && p.state == SOTBOX_STATE_RUNNING);
    assert(p.fork_attempts == 1 && p.waiting_reply_cap == 0);
    assert(pd_which == 7777); /* procd's pid, not proc_id or display */
    assert(sotbox_reap_x(42, 1, &code, &display) == -1); /* no second delivery */
    assert(sotbox_reap_x(43, 1, &code, &display) == 2);
    assert(code == 9 && display == 1043); /* other incarnation survived */
    assert(sotbox_reap_x(-1, 1, &code, &display) == -1);
    assert(sotbox_try_wakeup_waiter_x(2, 42, 1042, 7, 1) == 0 && sends == 1);
    p.state = SOTBOX_STATE_WAITING_FOR_CHILD; p.waiting_reply_cap = 99;
    assert(sotbox_try_wakeup_waiter_x(2, 42, 1042, 7, 1) == 0 && sends == 1);
    pd_identity = 8888;
    assert(zombie_display_for_procd(12) == 0); /* reused procd slot */
    pd_identity = 7777;
    memset(g_zombies, 0, sizeof(g_zombies));
    assert(zombie_display_for_procd(12) == 1043); /* queue eviction cannot lose PID */
}
int main(void) {
    blocked_wait(-1);
    blocked_wait(42);
    memset(g_slots, 0, sizeof(g_slots));
    int code = -1, display = -1;
    lucas_state_t late_parent = {.synthetic_pid=2, .proc_id=87};
    lucas_state_t late_child = {.synthetic_pid=3, .proc_id=88, .parent_proc_id=87};
    g_slots[1] = &late_parent; g_slots[2] = &late_child;
    zombie_put(3, 88, 1088, 139, 2); /* forced exit, parent not waiting */
    assert(sotbox_try_wakeup_waiter_x(3, 88, 1088, 139, 2) == 0);
    assert(sotbox_reap_x(-1, 1, &code, &display) == -1); /* not your child */
    assert(sotbox_reap_x(88, 2, &code, &display) == 3);
    assert(code == 139 && display == 1088);
    assert(sotbox_reap_x(-1, 2, &code, &display) == -1);
    lucas_state_t stranger = {.synthetic_pid=1, .proc_id=89, .state=SOTBOX_STATE_WAITING_FOR_CHILD,
                             .waiting_for_pid=90};
    lucas_state_t owner = {.synthetic_pid=2, .proc_id=87, .state=SOTBOX_STATE_WAITING_FOR_CHILD,
                          .waiting_for_pid=-1};
    g_slots[0] = &stranger; g_slots[1] = &owner;
    sends = 0;
    late_child.proc_id = 90;
    zombie_put(3, 90, 1090, 0, 2);
    assert(sotbox_try_wakeup_waiter_x(3, 90, 1090, 0, 2) == 1 && sends == 1);
    assert(stranger.state == SOTBOX_STATE_WAITING_FOR_CHILD);
    assert(owner.state == SOTBOX_STATE_RUNNING);
    assert(!sotbox_has_children(0, -1)); /* unrelated live processes */
    assert(sotbox_has_children(1, 90));
    assert(!sotbox_has_children(1, 999)); /* selected pid is not a child */
    zombie_put(3, 90, 1090, 0, 2);
    owner.proc_id = 91; /* parent slot reused */
    assert(sotbox_reap_x(-1, 2, &code, &display) == -1);
    assert(!sotbox_has_children(1, -1));
    zombie_put(1, 89, 1089, 0, 0); /* bootstrap orphan */
    assert(sotbox_reap_x(-1, 2, &code, &display) == -1);
    assert(!sotbox_has_children(1, -1));
    assert(sotbox_reap_x(89, 0, &code, &display) == 1); /* selftest */
    puts("wait4: exact-once, stable parent ownership, selected children and zombie PIDs OK");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    cfile, binary = Path(tmp) / 'wait4.c', Path(tmp) / 'wait4'
    cfile.write_text(header + queue + body + tests)
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', str(cfile), '-o', str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
