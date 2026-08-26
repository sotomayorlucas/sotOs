/*
 * sotOs · root task entry point
 *
 * Se ejecuta primero después del kernel. Su job:
 *   1. Bootstrap del environment (allocators, simple, vspace).
 *   2. Spawn del STO server con un endpoint nuevo.
 *   3. Spawn del test client con un cap minted del MISMO endpoint del
 *      server pero badged distinto (cada cliente = badge único).
 *   4. Esperar.
 *
 * The CPIO archive with child ELFs (sotOs-sto, sotOs-sto_hello,
 * sotOs-sto_conflict, sotOs-sto_isolation_test) is bundled into this binary
 * by src/root/CMakeLists.txt via MakeCPIO from seL4_tools. sel4utils
 * resolves the elf_name parameter against that embedded archive.
 */

#include "bootstrap.h"
#include "procd_shm_map.h"
#include "bytepipe_shm_map.h"
#include <stdio.h>
#include <string.h>
#include <sotos/string.h>
#include <sel4/sel4.h>
#include <simple/simple.h>
#include <sel4utils/process.h>
#include <vka/vka.h>
#include <vka/capops.h>
#include <orch/proto.h>

#define BADGE_STO_SERVER             0x1000  /* the server's listen endpoint badge */
#define BADGE_HELLO                  0xA001  /* sto_hello session badge */
#define BADGE_CAP_REVOKE             0xA002  /* sto_cap_revoke session badge */
#define BADGE_ORCH_STO               0xA003  /* sotFS-β-Phase-B · orch's STO session badge */
#define BADGE_ORCH_ANOMALY_EVENT    0xA004  /* Path D · badged anomaly event EP in orch's CSpace */
#define BADGE_ANOMALY_ORCH_CALLBACK 0xA005  /* Path D · badged orch EP in anomaly's CSpace */
#define BADGE_ORCH_SYNTH_EVENT     0xA006  /* sotNet-γ Phase 3-A · synth event EP in orch's CSpace */
/* BADGE_SYNTH_RESPONSE_TO_ORCH (0xA007) now lives in <orch/proto.h>, included
 * above: orch has to see it to compare it (known-gaps §5b).  A badge defined
 * only on the minting side can never be an authorisation decision. */
#define BADGE_PROCD_EVENT            0xA008  /* procd PR 4 · badged NTF cap in procd's CSpace (signals OR'd) */
/* §5e · A BADGE NAMES A PRINCIPAL, NOT AN OPERATION.
 *
 * This was BADGE_ANOMALY_OP_SET_TIER and was minted into BOTH anomaly and orch,
 * which is what an operation-named badge invites: procd could not tell which
 * process was asking, and its "anomaly-only" gate was not true -- orch calls
 * OP_SET_TIER too, through lucas_set_tier -> orch_procd_set_tier.
 *
 * One badge per principal, one cap per (principal, endpoint). The value 0xA009
 * is kept for anomaly so nothing on its wire changes. */
#define BADGE_PRINCIPAL_ANOMALY     0xA009  /* anomaly, on procd's listen EP */
#define BADGE_PRINCIPAL_ORCH        0xA00A  /* orch, on procd's listen EP    */

/* §5f · the compositor's untyped budget.
 *
 * Three small blocks: enough for the page tables of a few mapping windows, not
 * a heap. Deliberately NOT large ones -- taking those would strand blocks root's
 * own allocman needs, which is the failure mode root already demonstrated once
 * (see the arena-poisoning note in §5a). */
#define WL_UT_COUNT     3
#define WL_UT_BITS      16   /* 64 KiB each · ~15 page tables */
