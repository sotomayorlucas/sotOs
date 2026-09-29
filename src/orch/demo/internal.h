#ifndef ORCH_DEMO_INTERNAL_H
#define ORCH_DEMO_INTERNAL_H

#include <orch/sotbox.h>
#include <procd/proc.h>
#include "../spawn.h"

#define ORCH_VALIDATE_BOXES 4

/* Owned by dispatch.c for the process lifetime. Handlers borrow this context
 * across their nested fault loop. Normal reap alone destroys process resources;
 * a handler only releases the bookkeeping after the loop drains. Slot 0 also
 * serializes pooled compatibility commands; PROT_NONE deliberately uses slot 1. */
typedef struct {
	lucas_state_t states[ORCH_VALIDATE_BOXES];
	bool used[ORCH_VALIDATE_BOXES];
} orch_demo_context_t;

/* Existing services used by the scenario handlers. */
extern int g_egress_trusted_active; /* sotbox_table.c */
int lucas_seed_baked_wineprefix(void);
int orch_procd_spawn(uint64_t,
    uint32_t,
    int,
    const char *const[],
    proc_tier_t,
    uint64_t,
    uint32_t,
    const char *,
    uint32_t *,
    uint32_t *);

void orch_handle_gitdemo(orch_demo_context_t *demo);
void orch_handle_glibc(orch_demo_context_t *demo);
void orch_handle_gnu(orch_demo_context_t *demo);
void orch_handle_toolsfs(orch_demo_context_t *demo);
void orch_handle_glibcdyn(orch_demo_context_t *demo);
void orch_handle_install(orch_demo_context_t *demo);
void orch_handle_egress_dns(orch_demo_context_t *demo);
void orch_handle_egress_http(orch_demo_context_t *demo);
void orch_handle_egress_install(orch_demo_context_t *demo);
void orch_handle_egress_python(orch_demo_context_t *demo);
void orch_handle_egress_pip(orch_demo_context_t *demo);
void orch_handle_py_e2e(orch_demo_context_t *demo);
void orch_handle_egress_pipdeps(orch_demo_context_t *demo);
void orch_handle_egress_pip_build(orch_demo_context_t *demo);
void orch_handle_doom(orch_demo_context_t *demo);
void orch_handle_doomwl(orch_demo_context_t *demo);
void orch_handle_gtkspike(orch_demo_context_t *demo);
void orch_handle_gtk3demo(orch_demo_context_t *demo);
void orch_handle_widgetfactory(orch_demo_context_t *demo);
void orch_handle_validate(orch_demo_context_t *demo);
void orch_handle_arena_churn(orch_demo_context_t *demo);
void orch_handle_mapfixed(orch_demo_context_t *demo);
void orch_handle_protnone(orch_demo_context_t *demo);
void orch_handle_wine(orch_demo_context_t *demo, int baked, int pe_mode);

#endif
