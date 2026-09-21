#pragma once
#include <stdint.h>

/* ── COLAPSADOR DE RAFAGAS PARA LA CONSOLA DEL OPERADOR ────────────────────
 *
 * MEDIDO, no supuesto.  En la corrida del oraculo gVisor del 2026-09-20 el
 * serial llevo 6.3 MiB, y 5.8 MiB (88.7%) eran cinco flujos de diagnostico por
 * operacion: `[sto] tx=` BEGIN/COMMIT, `[wal] kind=`, `[sotfs] write`,
 * `[graph-curvature]` y `[sottrace]`.
 *
 * Eso no es gratis.  Cada byte de consola es un IOPort_Out8 · una llamada a
 * seL4 y una salida del invitado a QEMU: ~65 us por caracter.  5.8 MiB son
 * ~6.3 MINUTOS de reloj gastados en imprimir.  Seis tests lo demostraron:
 *
 *     MMapFileTest.Read   12317 lineas de serial   49834 ms
 *     (un test que escribe una pagina de a UN byte: 2049 write(2), y cada uno
 *      emitia SEIS lineas)
 *
 * frente a una mediana de ~30 lineas y ~55 ms en los otros 548 tests.  La
 * suite se cortaba por tiempo justo ahi, y esos minutos son exactamente los
 * que les faltaban a los 74 casos que nunca llegaban a reportarse.
 *
 * Tambien es un problema de engano, no solo de velocidad: un Linux real no
 * tarda 24 ms en escribir un byte, y un atacante que escribe un archivo no
 * inunda la consola del operador.  El coste era en si mismo una pista.
 *
 * NO se apaga el diagnostico · se colapsa la REPETICION.  Se imprimen enteras
 * las primeras de una racha, despues una de cada tantas (con el total corrido,
 * asi que nadie tiene que adivinar cuanto se callo), y la racha se reinicia en
 * cuanto cambia la IDENTIDAD de la operacion (otro inode, otra clase de tx).
 * Actividad variada —que es la que el operador mira— se ve igual que antes;
 * solo se calla el machaque identico.  Ver tambien los contadores que expone
 * sot_burst_muted_total() para que el silencio sea auditable. */

enum {
    SOT_BURST_STO_TX = 0,   /* [sto] tx=N BEGIN/COMMIT            */
    SOT_BURST_WAL,          /* [wal] tx=N kind=...                */
    /* LOS EVENTOS DE ANOMALIA VAN EN SU PROPIA RANURA.
     *
     * Compartian ranura con `[wal] kind=write` y por eso no colapsaba NADA: los
     * dos flujos se ALTERNAN (un write emite los dos), cada uno con su propia
     * identidad, asi que la identidad cambiaba en cada llamada y la racha se
     * reiniciaba siempre.  Medido: 2049 y 2049 lineas, ni una callada.
     *
     * Es el mismo defecto que este arco viene sacando —una ranura para un
     * hecho de dos valores— aparecido dentro del arreglo que vino a medirlo. */
    SOT_BURST_WAL_ANOM,     /* [wal] kind=anomaly_ev ...          */
    SOT_BURST_SOTFS_WR,     /* [sotfs] write inode=...            */
    SOT_BURST_CURV,         /* [graph-curvature] op=...           */
    SOT_BURST_N
};

#define SOT_BURST_HEAD  8u     /* las primeras de la racha salen enteras */
#define SOT_BURST_EVERY 512u   /* despues, una de cada tantas            */

/* 1 = imprimir esta linea · 0 = callarla.
 * `ident` identifica la operacion (inode, hash de la etiqueta...).  Cambiar de
 * identidad reinicia la racha. */
int  sot_burst_ok(int stream, uint64_t ident);

/* Cuantas lineas se callaron en la racha en curso de ese flujo · para que la
 * linea periodica pueda decirlo, y para auditar el silencio. */
unsigned long sot_burst_muted(int stream);
unsigned long sot_burst_muted_total(void);

/* Hash barato para usar una cadena como identidad. */
static inline uint64_t sot_burst_ident_str(const char *s)
{
    uint64_t h = 1469598103934665603ull;          /* FNV-1a */
    while (s && *s) { h ^= (unsigned char)*s++; h *= 1099511628211ull; }
    return h;
}
