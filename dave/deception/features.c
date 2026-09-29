/*
 * daVE · el registro de features · metadata pura.  Ver features.h.
 *
 * Este archivo no toca la memoria de ninguna caja ni referencia un funtor: es
 * data.  El binding indice→funtor vive en policy.c, del lado del box.
 */
#include "features.h"

/* El ORDEN es el del checklist · el bit `i` del mask es esta fila `i`.
 * `group >= 0` marca piezas excluyentes (ocultar XOR mostrar en una categoria). */
static const dave_feature_meta_t g_features[] = {
    { "no-debugger",     "Ocultar depurador",
      "PROCINFO/PEB dicen que NO hay depurador",
      DAVE_HOOK_PROCINFO, 0, 0 },
    { "reveal-debugger", "Mostrar depurador (honey)",
      "PROCINFO/PEB dicen que SI hay depurador · observa la evasion",
      DAVE_HOOK_PROCINFO, 0, 1 },
    { "normal-machine",  "Hardware de usuario normal",
      "SYSINFO se ve como una maquina comun, sin rastros de VM",
      DAVE_HOOK_SYSINFO,  1, 0 },
    { "analyst-machine", "Maquina de analista (honey)",
      "SYSINFO muestra Wireshark y artefactos de VM",
      DAVE_HOOK_SYSINFO,  1, 1 },
    { "timing-jitter",   "Jitter de timing",
      "QPC/tick con ruido · rompe los anti-sandbox por reloj",
      DAVE_HOOK_TIMING,  -1, 0 },
    { "timing-coherent", "Relojes unidos",
      "QPC, tick y system-time cuentan la misma historia",
      DAVE_HOOK_TIMING,  -1, 0 },
    { "hide-vm-registry","Ocultar VM en registro",
      "las claves que delatan un hipervisor no existen",
      DAVE_HOOK_REGISTRY,-1, 0 },
    { "hide-vm-files",   "Ocultar archivos de VM",
      "los archivos de guest-tools/hipervisor no existen",
      DAVE_HOOK_FILESYS, -1, 0 },
};

#define DAVE_FEATURE_N ((int)(sizeof g_features / sizeof g_features[0]))

int dave_feature_count(void) { return DAVE_FEATURE_N; }

const dave_feature_meta_t *dave_feature_at(int i)
{
    if (i < 0 || i >= DAVE_FEATURE_N) return NULL;
    return &g_features[i];
}

void dave_feature_peb_from_mask(uint64_t mask,
                                uint8_t *being_debugged, uint32_t *nt_global_flag)
{
    uint8_t bd = 0; uint32_t ngf = 0;
    for (int i = 0; i < DAVE_FEATURE_N && i < 64; ++i) {
        if (!(mask & (1ull << i))) continue;
        if (g_features[i].cat == DAVE_HOOK_PROCINFO && g_features[i].reveal) {
            bd = 1; ngf = 0x70;   /* igual que honey-environment */
        }
    }
    if (being_debugged) *being_debugged = bd;
    if (nt_global_flag) *nt_global_flag = ngf;
}
