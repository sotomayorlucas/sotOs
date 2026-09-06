#!/usr/bin/env python3
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
PROTO_H = ROOT / "include/orch/proto.h"
SOTBOX_H = ROOT / "include/orch/sotbox.h"
TABLE_C = ROOT / "src/orch/sotbox_table.c"
SOTSHELL = ROOT / "src/sotshell/commands_process.c"

RESOURCE_FIELDS = (
    "resource_open_fds",
    "resource_vfs_fds",
    "resource_socket_fds",
    "resource_pipe_fds",
    "resource_lazy_regions",
    "resource_reply_caps",
    "resource_threads",
    "resource_arena_attached",
)


def fail(msg: str) -> None:
    print(f"[sotbox-resource-status] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    m = re.search(rf"(?:void|uint16_t)\s+{name}\s*\([^)]*\)\s*\{{", text)
    if not m:
        fail(f"{name} not found")
    depth = 0
    for i in range(m.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1]
    fail(f"{name} body did not close")
    raise AssertionError("unreachable")


proto = PROTO_H.read_text()
for field in RESOURCE_FIELDS:
    if f"uint16_t {field};" not in proto:
        fail(f"orch_status_entry_t missing uint16_t {field}")
if "_Static_assert(sizeof(orch_status_reply_t) <= 120 * sizeof(long)" not in proto:
    fail("orch_status_reply_t must assert it fits the seL4 MR budget")

sotbox_h = SOTBOX_H.read_text()
for token in (
    "typedef struct sotbox_resource_counts",
    "uint16_t open_fds;",
    "uint16_t vfs_fds;",
    "uint16_t socket_fds;",
    "uint16_t pipe_fds;",
    "uint16_t lazy_regions;",
    "uint16_t reply_caps;",
    "uint16_t threads;",
    "uint16_t arena_attached;",
    "} sotbox_resource_counts_t;",
    "void            sotbox_resource_snapshot(lucas_state_t *st,",
    "uint16_t        sotbox_resource_critical_residuals(const sotbox_resource_counts_t *resources);",
):
    if token not in sotbox_h:
        fail(f"sotbox.h missing resource snapshot API token: {token}")

table = TABLE_C.read_text()
resource_body = fn_body(table, "sotbox_resource_snapshot")
for needle in (
    "memset(out, 0, sizeof(*out));",
    "for (int fd = 0; fd < LUCAS_MAX_FDS; ++fd)",
    "if (st->fds[fd].kind == LUCAS_FD_INVALID) continue;",
    "++out->open_fds;",
    "case LUCAS_FD_VFS:",
    "++out->vfs_fds;",
    "case LUCAS_FD_SOCKET:",
    "++out->socket_fds;",
    "case LUCAS_FD_PIPE_READ:",
    "case LUCAS_FD_PIPE_WRITE:",
    "++out->pipe_fds;",
    "for (int lr = 0; lr < LUCAS_MAX_LAZY_REGIONS; ++lr)",
    "if (st->lazy_regions[lr].in_use) ++out->lazy_regions;",
    "if (st->saved_reply_cap) ++out->reply_caps;",
    "if (st->waiting_reply_cap) ++out->reply_caps;",
    "if (st->pipe_reply_cap) ++out->reply_caps;",
    "if (st->console_reply_cslot) ++out->reply_caps;",
    "out->threads = (uint16_t)(st->n_threads + (st->client_tcb ? 1 : 0));",
    "out->arena_attached = st->arena ? 1u : 0u;",
):
    if needle not in resource_body:
        fail(f"resource helper missing accounting fragment: {needle}")

critical_body = fn_body(table, "sotbox_resource_critical_residuals")
for needle in (
    "if (!resources) return 0;",
    "resources->reply_caps",
    "resources->threads",
    "resources->arena_attached",
):
    if needle not in critical_body:
        fail(f"critical residual helper missing fragment: {needle}")

body = fn_body(table, "sotbox_status_snapshot")
for needle in (
    "sotbox_resource_counts_t resources;",
    "sotbox_resource_snapshot(st, &resources);",
    "e->resource_open_fds       = resources.open_fds;",
    "e->resource_vfs_fds        = resources.vfs_fds;",
    "e->resource_socket_fds     = resources.socket_fds;",
    "e->resource_pipe_fds       = resources.pipe_fds;",
    "e->resource_lazy_regions   = resources.lazy_regions;",
    "e->resource_reply_caps     = resources.reply_caps;",
    "e->resource_threads        = resources.threads;",
    "e->resource_arena_attached = resources.arena_attached;",
):
    if needle not in body:
        fail(f"status snapshot missing resource helper fragment: {needle}")

destroy_body = fn_body(table, "sotbox_destroy")
for needle in (
    "sotbox_resource_counts_t pre_resources;",
    "sotbox_resource_snapshot(st, &pre_resources);",
    "destroy resources slot=%d pid=%d",
    "pre_resources.open_fds",
    "pre_resources.reply_caps",
    "pre_resources.arena_attached",
    "extern void lucas_threads_suspend_all(lucas_state_t *st);",
    "lucas_threads_suspend_all(st);",
    "st->saved_reply_cap = 0;",
    "st->waiting_reply_cap = 0;",
    "st->pipe_reply_cap = 0;",
    "st->console_reply_cslot = 0;",
    "sotbox_resource_counts_t post_resources;",
    "sotbox_resource_snapshot(st, &post_resources);",
    "uint16_t critical_residuals = sotbox_resource_critical_residuals(&post_resources);",
    "if (critical_residuals != 0)",
    "destroy residual-critical slot=%d pid=%d",
    "post_resources.reply_caps",
    "post_resources.threads",
    "post_resources.arena_attached",
):
    if needle not in destroy_body:
        fail(f"destroy path missing resource accounting fragment: {needle}")

sotshell = SOTSHELL.read_text()
for token in (
    "resources fds=%u vfs=%u sock=%u pipe=%u lazy=%u replycaps=%u threads=%u arena=%u",
    "fds=%u sock=%u replycaps=%u arena=%u",
    "e->resource_open_fds",
    "e->resource_socket_fds",
    "e->resource_reply_caps",
    "e->resource_arena_attached",
):
    if token not in sotshell:
        fail(f"sotshell output missing resource token: {token}")

print("[sotbox-resource-status] PASS: operator status includes minimal resource counters")
