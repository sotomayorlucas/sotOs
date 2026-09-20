/*
 * daVE · registro de builds · el porque esta en nt_syscalls.h.
 */
#include "nt_syscalls.h"

/* Un extern por tabla generada.  Es la UNICA linea que hay que tocar al
 * agregar un build, y el test comprueba que el `build` de cada tabla coincide
 * con el que aparece en su nombre: un registro cuyo indice no coincide con el
 * contenido es la forma clasica de despachar con la tabla equivocada. */
extern const dave_syscall_build_t dave_syscalls_build_26100;

static const dave_syscall_build_t *const g_builds[] = {
    &dave_syscalls_build_26100,
};

const dave_syscall_build_t *const *dave_syscall_builds(size_t *n)
{
    if (n) *n = sizeof(g_builds) / sizeof(g_builds[0]);
    return g_builds;
}

const dave_syscall_build_t *dave_syscalls_for_build(uint32_t build)
{
    for (size_t i = 0; i < sizeof(g_builds) / sizeof(g_builds[0]); ++i)
        if (g_builds[i]->build == build) return g_builds[i];
    return NULL;
}

const char *dave_nt_raw_syscall_name(uint32_t build, uint32_t sysno)
{
    /* ── LA SEGUNDA TABLA · win32k ────────────────────────────────────────
     *
     * NT tiene DOS tablas de syscalls: la de ntdll y la de win32k, que es
     * donde viven las ventanas, los mensajes y el dibujo.  En x64 se
     * distinguen por el bit 0x1000 del numero.
     *
     * Mirar solo la primera hacia que `NtUserCreateWindowEx` —una syscall
     * de VERDAD, con su numero de verdad— cayera en «el numero no existe en
     * ese build».  Y el numero sale de win32u.dll con el mismo criterio que
     * los de ntdll: no se inventa ninguno. */
    if (sysno & 0x1000u) {
        size_t n = 0;
        const dave_raw_syscall_t *w = dave_win32k_rows(&n);
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (w[mid].sysno == (uint16_t)sysno) return w[mid].name;
            if (w[mid].sysno < (uint16_t)sysno) lo = mid + 1;
            else hi = mid;
        }
        return NULL;
    }

    const dave_syscall_build_t *b = dave_syscalls_for_build(build);
    if (!b || sysno > 0xFFFF) return NULL;

    /* Busqueda binaria · las filas salen ordenadas por sysno del generador.
     * Se hace en el camino de fault y 488 comparaciones lineales por syscall
     * cruda serian visibles desde el binario · el tiempo que tarda una
     * syscall en resolverse es una huella de temporizacion. */
    size_t lo = 0, hi = b->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (b->rows[mid].sysno == (uint16_t)sysno) return b->rows[mid].name;
        if (b->rows[mid].sysno < (uint16_t)sysno) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}
