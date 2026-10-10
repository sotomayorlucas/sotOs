/* lucAs · las syscalls chicas que faltaban · cada una con la semantica de Linux, no un «return 0» generico
 *
 * Estaban fuera de la tabla de despacho (169 de las 385 de x86_64 no tenian caso).  En las corridas medidas ninguna llego a pedirse
 * —el contador de cobertura de fault_loop.c no anoto un solo ENOSYS—, pero son las que usa una herramienta comun en cuanto se sale
 * del camino de una shell: `nice`/`renice` (getpriority/setpriority), `setarch -R` (personality), `time` y `ps` (times), `sync`,
 * `sort` y `cp` (fadvise64, que era un no-op que aceptaba un fd cerrado), una base de datos que bloquea toda su memoria (mlockall),
 * y un programa viejo que todavia llama `eventfd` y no `eventfd2`.  Un ENOSYS en cualquiera de ellas es una maquina que no es Linux.
 *
 * Lo que NO esta aca, a proposito: timerfd, signalfd, inotify, splice/tee, pidfd y mincore piden un modelo (un descriptor nuevo, una
 * cola de eventos, memoria por pagina) y un exito vacio seria peor que el ENOSYS — el programa esperaria eventos que nunca llegan.
 */
#include <stdint.h>
#include <string.h>
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/clock.h>
#include <lucas/truth.h>

#define LX_ESRCH 3

int lucas_persona_uid0(lucas_state_t *st);
int lucas_copy_to_client(lucas_state_t *st, uintptr_t dst, const void *src, size_t n);
int64_t lucas_sys_eventfd2(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

/* ¿«who» nombra a ESTE proceso (o a su grupo / su usuario)?  lucAs no expone los demas procesos de la caja a esta syscall: otro pid
 * es ESRCH, que es lo que contesta Linux por un pid que no existe — y no es mentira, porque la caja no tiene permiso sobre los demas. */
static int prio_target_is_self(lucas_state_t *st, uint64_t which, uint64_t who)
{
    if (which > 2) return -1;                                  /* PRIO_PROCESS 0 · PRIO_PGRP 1 · PRIO_USER 2 */
    if (who == 0) return 1;
    if (which == 0 || which == 1) return (int64_t)who == (int64_t)st->synthetic_pid;
    return (int64_t)who == (lucas_persona_uid0(st) ? 0 : 1000);
}

/* getpriority(which, who) · el ABI del NUCLEO devuelve 20 - nice (1..40) para que un valor negativo no se confunda con un error;
 * glibc deshace la cuenta.  Devolver el nice crudo haria que `nice` imprima 20 en un proceso con nice 0. */
int64_t lucas_sys_getpriority(lucas_state_t *st, uint64_t which, uint64_t who,
                              uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    int t = prio_target_is_self(st, which, who);
    if (t < 0) return -(int64_t)LX_EINVAL;
    if (!t) return -(int64_t)LX_ESRCH;
    return 20 - (int64_t)st->nice;
}

/* setpriority(which, who, prio) · se recorta a [-20, 19] como Linux; BAJAR el nice (subir la prioridad) pide CAP_SYS_NICE: un usuario
 * comun recibe EACCES, root no. */
int64_t lucas_sys_setpriority(lucas_state_t *st, uint64_t which, uint64_t who, uint64_t prio,
                              uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    int t = prio_target_is_self(st, which, who);
    if (t < 0) return -(int64_t)LX_EINVAL;
    if (!t) return -(int64_t)LX_ESRCH;
    int64_t n = (int64_t)(int32_t)prio;
    if (n < -20) n = -20;
    if (n > 19) n = 19;
    if (n < st->nice && !lucas_persona_uid0(st)) return -(int64_t)LX_EACCES;
    st->nice = (int8_t)n;
    return 0;
}

/* personality(persona) · 0xffffffff es la CONSULTA; cualquier otro valor la fija y devuelve la anterior.  Linux NO valida el valor
 * (kernel/exec_domain.c: set_personality y listo), asi que aca tampoco: un EINVAL por un dominio raro seria una diferencia medible.
 * ADDR_NO_RANDOMIZE es la de `setarch -R`, que es como un atacante desactiva ASLR para su exploit: queda guardada, no se ignora. */
int64_t lucas_sys_personality(lucas_state_t *st, uint64_t persona,
                              uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    uint32_t prev = st->personality, p = (uint32_t)persona;
    if (p != 0xffffffffu) st->personality = p;
    return (int64_t)prev;
}

/* times(buf) · los tiempos de CPU van en cero —getrusage dice lo mismo, y las dos tienen que coincidir— y el valor de retorno son
 * ticks de reloj (USER_HZ = 100) del MISMO uptime que /proc/uptime y sysinfo (truth_core.c): `ps` y `time` restan los dos. */
int64_t lucas_sys_times(lucas_state_t *st, uint64_t buf,
                        uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (buf) {
        int64_t tms[4] = { 0, 0, 0, 0 };
        if (lucas_copy_to_client(st, (uintptr_t)buf, tms, sizeof(tms))) return -(int64_t)LX_EFAULT;
    }
    struct truth_machine m;
    truth_get_machine(st, &m);
    int64_t s = 0, ns = 0;
    lucas_now_monotonic(&s, &ns);
    return (int64_t)m.uptime_sec * 100 + ns / 10000000;
}

/* el fd existe · lo que sync/fadvise/readahead miran antes de no hacer nada */
static int fd_open(const lucas_state_t *st, uint64_t fd)
{   /* la MISMA regla que sys_fsync (dispatch.c): los std pueden tener kind INVALID y estar abiertos */
    return (int64_t)fd >= 0 && fd < LUCAS_MAX_FDS && (st->fds[fd].kind != LUCAS_FD_INVALID || st->fds[fd].is_std);
}

/* sync() / syncfs(fd) · el almacen de la caja no tiene un cache sucio que bajar: lo escrito ya esta.  syncfs mira el fd. */
int64_t lucas_sys_sync(lucas_state_t *st, uint64_t _0, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)_0; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return 0;
}
int64_t lucas_sys_syncfs(lucas_state_t *st, uint64_t fd, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return fd_open(st, fd) ? 0 : -(int64_t)LX_EBADF;
}

/* fadvise64(fd, off, len, advice) · un consejo: no cambia lo que se lee.  Pero Linux valida: EBADF por el fd, ESPIPE sobre un pipe,
 * EINVAL por un consejo que no existe (0..5) o un largo negativo. */
int64_t lucas_sys_fadvise64(lucas_state_t *st, uint64_t fd, uint64_t off, uint64_t len, uint64_t advice,
                            uint64_t _4, uint64_t _5)
{
    (void)off; (void)_4; (void)_5;
    if (!fd_open(st, fd)) return -(int64_t)LX_EBADF;
    lucas_fd_kind_t k = st->fds[fd].kind;
    if (k == LUCAS_FD_PIPE_READ || k == LUCAS_FD_PIPE_WRITE) return -(int64_t)LX_ESPIPE;
    if (advice > 5 || (int64_t)len < 0) return -(int64_t)LX_EINVAL;
    return 0;
}

/* readahead(fd, off, count) · como fadvise(WILLNEED), pero solo sobre un archivo: EINVAL sobre lo que no lo es */
int64_t lucas_sys_readahead(lucas_state_t *st, uint64_t fd, uint64_t off, uint64_t count,
                            uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)off; (void)count; (void)_3; (void)_4; (void)_5;
    if (!fd_open(st, fd)) return -(int64_t)LX_EBADF;
    return st->fds[fd].kind == LUCAS_FD_VFS ? 0 : -(int64_t)LX_EINVAL;
}

/* mlockall/munlockall/mlock2 · la memoria de la caja no se pagina a disco, asi que ya esta «bloqueada»: exito (mlock y munlock ya
 * estaban, como no-op en la tabla safe_noop de dispatch.c).  Las banderas se validan como en Linux (mlockall: MCL_CURRENT 1 |
 * MCL_FUTURE 2 | MCL_ONFAULT 4, y ONFAULT solo no vale; mlock2: MLOCK_ONFAULT 1); la direccion de mlock2 no se comprueba contra el
 * mapa — Linux daria ENOMEM por un rango sin mapear. */
int64_t lucas_sys_mlock2(lucas_state_t *st, uint64_t addr, uint64_t len, uint64_t flags, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)addr; (void)len; (void)_3; (void)_4; (void)_5;
    return (flags & ~1ull) ? -(int64_t)LX_EINVAL : 0;
}
int64_t lucas_sys_mlockall(lucas_state_t *st, uint64_t flags, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (!flags || (flags & ~7ull) || flags == 4) return -(int64_t)LX_EINVAL;
    return 0;
}
int64_t lucas_sys_munlockall(lucas_state_t *st, uint64_t _0, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)_0; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return 0;
}

/* eventfd(initval) · la forma vieja, sin banderas: es eventfd2(initval, 0) en el nucleo tambien */
int64_t lucas_sys_eventfd(lucas_state_t *st, uint64_t initval, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2;
    return lucas_sys_eventfd2(st, initval, 0, 0, _3, _4, _5);
}
