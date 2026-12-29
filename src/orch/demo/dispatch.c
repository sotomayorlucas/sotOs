#include <sot/ipc.h>
#include "../demo.h"
#include "internal.h"

static orch_demo_context_t context;

static void
wine_fresh(orch_demo_context_t *demo)
{
	orch_handle_wine(demo, 0, 0);
}
static void
wine_baked(orch_demo_context_t *demo)
{
	orch_handle_wine(demo, 1, 0);
}
static void
wine_crt(orch_demo_context_t *demo)
{
	orch_handle_wine(demo, 1, 1);
}
static void
wine_gui(orch_demo_context_t *demo)
{
	orch_handle_wine(demo, 1, 2);
}

static const struct {
	sot_word_t op;
	void (*run)(orch_demo_context_t *);
} commands[] = {
    {ORCH_OP_VALIDATE, orch_handle_validate},
    {ORCH_OP_DOOM, orch_handle_doom},
    {ORCH_OP_GITDEMO, orch_handle_gitdemo},
    {ORCH_OP_GLIBC, orch_handle_glibc},
    {ORCH_OP_GNU, orch_handle_gnu},
    {ORCH_OP_GLIBCDYN, orch_handle_glibcdyn},
    {ORCH_OP_INSTALL, orch_handle_install},
    {ORCH_OP_EGRESS_DNS, orch_handle_egress_dns},
    {ORCH_OP_EGRESS_HTTP, orch_handle_egress_http},
    {ORCH_OP_EGRESS_INSTALL, orch_handle_egress_install},
    {ORCH_OP_EGRESS_PYTHON, orch_handle_egress_python},
    {ORCH_OP_ARENA_CHURN, orch_handle_arena_churn},
    {ORCH_OP_EGRESS_PIP, orch_handle_egress_pip},
    {ORCH_OP_EGRESS_PIPDEPS, orch_handle_egress_pipdeps},
    {ORCH_OP_TOOLS_FS, orch_handle_toolsfs},
    {ORCH_OP_PY_E2E, orch_handle_py_e2e},
    {ORCH_OP_EGRESS_PIP_BUILD, orch_handle_egress_pip_build},
    {ORCH_OP_DOOMWL, orch_handle_doomwl},
    {ORCH_OP_GTKSPIKE, orch_handle_gtkspike},
    {ORCH_OP_GTK3DEMO, orch_handle_gtk3demo},
    {ORCH_OP_WIDGETFACTORY, orch_handle_widgetfactory},
    {ORCH_OP_MAPFIXED, orch_handle_mapfixed},
    {ORCH_OP_PROTNONE, orch_handle_protnone},
    {ORCH_OP_WINE, wine_fresh},
    {ORCH_OP_WINE_CRT, wine_crt},
    {ORCH_OP_WINE_GUI, wine_gui},
    {ORCH_OP_WINE_BAKED, wine_baked},
};

bool
orch_demo_dispatch(sot_word_t op, bool ready)
{
	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
		if (commands[i].op != op)
			continue;
		if (!ready) {
			sot_msg_t m;
			sot_msg_init(&m, 1);
			sot_msg_reply(&m);
		} else
			commands[i].run(&context);
		return true;
	}
	return false;
}
