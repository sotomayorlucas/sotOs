/* daVE · KUSER_SHARED_DATA · el porque esta en kuser.h */
#include "kuser.h"
#include "../nt_table.h"
#include "tz.h"
#include <string.h>

/* KSYSTEM_TIME · `{ ULONG LowPart; LONG High1Time; LONG High2Time; }`.
 *
 * Los DOS campos altos no son un descuido del ABI: son un candado sin
 * candado.  Quien lee toma High1, LowPart y High2, y si los dos altos no
 * coinciden vuelve a empezar — asi no hace falta bloquear una pagina que todo
 * el sistema lee.  Escribir solo uno de los dos deja al lector girando para
 * siempre sobre un valor que nunca se estabiliza. */
static void put_ksystime(uint8_t *p, uint64_t v)
{
    uint32_t lo = (uint32_t)v, hi = (uint32_t)(v >> 32);
    memcpy(p + 0, &lo, 4);
    memcpy(p + 4, &hi, 4);
    memcpy(p + 8, &hi, 4);
}

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

uint32_t dave_kuser_write(dave_io_ctx_t *c, uint64_t base)
{
    if (!c || !base) return DAVE_STATUS_INVALID_PARAMETER;

    static uint8_t pg[DAVE_KUSER_SIZE];
    memset(pg, 0, sizeof(pg));

    /* ── el tiempo · TODO sale del contexto, no de constantes de aqui ─────
     *
     * Y PASA POR LA CADENA DE DECEPTION ANTES DE PUBLICARSE.
     *
     * Es el punto entero del hallazgo F1.  Una politica que miente sobre el
     * tiempo por `NtQuerySystemTime` y deja esta pagina con la verdad se
     * contradice a si misma, y la contradiccion es MAS detectable que
     * cualquiera de las dos respuestas: basta comparar las dos.
     *
     * Se aplica a `uptime` y no a cada campo por separado porque los campos
     * son el MISMO hecho en tres unidades —tiempo de interrupcion, hora del
     * sistema y ticks—, y dejarlos mentir por separado daria una maquina cuyo
     * reloj no cuadra consigo mismo.  Un funtor toca UNA magnitud y las tres
     * salen coherentes. */
    uint64_t up = c->uptime_100ns;
    (void)dave_nt_apply_hook(c, DAVE_HOOK_TIMING, "KUSER_SHARED_DATA",
                             DAVE_STATUS_SUCCESS, &up);
    const uint64_t now  = c->boot_time_100ns + up;

    put32(pg + 0x004, DAVE_KUSER_TICK_MULT);        /* TickCountMultiplier */
    put_ksystime(pg + 0x008, up);                   /* InterruptTime       */
    put_ksystime(pg + 0x014, now);                  /* SystemTime          */
    /* TimeZoneBias · la zona de la caja (tz.h), en 100 ns: UTC sin persona */
    put_ksystime(pg + 0x020, (uint64_t)((int64_t)dave_tz_at(c->tz_index)->bias * 600000000ll));
    /* TickCount · la MISMA magnitud que InterruptTime, en otra unidad.  Si
     * salieran de dos sitios se separarian, y una maquina cuyo contador de
     * ticks no cuadra con su tiempo de interrupcion no existe. */
    put_ksystime(pg + 0x320, up / DAVE_KUSER_TICK_100NS);

    /* ── quien es esta maquina ───────────────────────────────────────────*/
    { static const char root[] = "C:\\windows";     /* NtSystemRoot @0x030 */
      for (unsigned i = 0; root[i]; ++i) {
          uint16_t wc = (uint16_t)(uint8_t)root[i];
          memcpy(pg + 0x030 + i * 2, &wc, 2);
      } }
    put32(pg + 0x260, 26100);                       /* NtBuildNumber       */
    put32(pg + 0x264, 1);                           /* NtProductType · WinNt */
    pg[0x268] = 1;                                  /* ProductTypeIsValid  */
    { uint16_t arch = 9; memcpy(pg + 0x26a, &arch, 2); }  /* AMD64 */
    put32(pg + 0x26c, 10);                          /* NtMajorVersion      */
    put32(pg + 0x270, 0);                           /* NtMinorVersion      */
    /* ProcessorFeatures · las del x86-64 estandar, RDTSC incluida (PF_ 8).
     * El oraculo la comprueba directamente (virtual.c:1976): un sandbox que
     * dice «no hay RDTSC» en una maquina x86-64 es una huella. */
    for (unsigned i = 0; i < 16; ++i) pg[0x274 + i] = 1;

    /* ── LA SONDA ANTI-DEPURADOR QUE NO PASA POR NINGUNA Nt* ─────────────
     *
     * `KdDebuggerEnabled` lo lee el programa DIRECTAMENTE de esta pagina.  Un
     * sandbox que solo enganche `NtSystemDebugControl` no ve la comprobacion
     * pasar — es el mismo agujero que `PEB->BeingDebugged`, y la razon por la
     * que esta pagina es superficie de deception.
     *
     * Aqui va la VERDAD: no hay depurador de kernel.  La mentira, si hace
     * falta, la pone la politica — que es lo que el goal pide y lo que hace
     * que quede auditada. */
    pg[0x2d4] = 0;                                  /* KdDebuggerEnabled   */
    pg[0x2d5] = 1;                                  /* NXSupportPolicy · daVE
                                                     * aplica NX SIEMPRE, asi
                                                     * que es AlwaysOn y no
                                                     * OptIn */
    put32(pg + 0x2d8, 1);                           /* ActiveConsoleId     */

    /* ── lo que daVE mide de verdad ──────────────────────────────────────*/
    put64(pg + 0x300, c->qpc_freq);                 /* QpcFrequency        */
    put32(pg + 0x3c0, c->n_processors);             /* ActiveProcessorCount */
    pg[0x3c4] = 1;                                  /* ActiveGroupCount    */

    /* `NumberOfPhysicalPages` @0x2e8 · la MISMA cuenta que SystemBasicInformation (c->ram_total): la de la maquina, que orch mide
     * (orch_ram_total_bytes), o la que declara la politica.  Iba en cero «hasta tener una respuesta honesta»: la respuesta honesta
     * es la que /proc/meminfo de lucAs ya da. */
    put32(pg + 0x2e8, (uint32_t)(c->ram_total >> 12));
    /* `XState` @0x3d8 tambien en cero · sin caracteristicas extendidas
     * habilitadas, que es literalmente cierto en esta caja. */

    if (c->mem.write(c->mem.user, base, pg, sizeof(pg)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}
