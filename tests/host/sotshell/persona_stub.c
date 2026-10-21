/* commands_system.c lee la tabla de personas (`sotctl persona …`) y llama a la consola de deception (`deception
 * rearm`).  La tabla es la de verdad (src/lucas/persona_session.c, con la identidad de fixture de stubs/); el rearm
 * vive en commands_deception.c, que habla con orch por IPC, y ningun caso de estas pruebas lo usa. */
#define SOTOS_PERSONA_IDENTITY_GENERATED 1
#include "../../../src/lucas/persona_session.c"
#include "commands_deception.h"

int sotshell_deception_rearm(sot_cap_t orch_ep) { (void)orch_ep; return 0; }
