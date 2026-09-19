/*
 * daVE · el backend de seL4 para el aplicador del plan de mapeo.
 *
 * Traduce las tres operaciones de dave_map_backend_t a las llamadas reales.
 * La SECUENCIA y los DERECHOS —que es donde estuvieron los defectos— viven en
 * dave/vm/mapper.c y se prueban en el host; esto es la traduccion.
 *
 * SOBRE "PURE C SOBRE libsel4 RAW"
 *
 * La restriccion del goal es sobre lo que corre DENTRO de la caja: nada de
 * libc ni de sel4utils del lado del binario de Windows.  Este archivo corre en
 * ORCH, que ya tiene la abstraccion de vspace y que es quien construye la caja
 * — el documento compartido (§4) lo da por compartido con lucAs.  Montar aqui
 * un gestor de tablas de paginas propio seria una segunda implementacion del
 * mismo hecho, que es el defecto que este arbol viene pagando.
 *
 * NX · LA CICATRIZ QUE ESTE ARCHIVO HEREDA
 *
 * `vspace_new_pages_at_vaddr` mapea con los atributos POR DEFECTO, que no
 * incluyen ExecuteNever.  En lucAs eso —mas un `makeUserPTE` que cableaba
 * xd=0 porque `head.S` nunca encendia EFER.NXE— dejo el puerto entero SIN DEP,
 * y ninguna prueba de compatibilidad lo preguntaba porque el binario arranca
 * igual.  Aqui se vuelve a mapear cada frame con los atributos correctos, que
 * es el idiom de mprotect ya escrito en handlers_mem.c.
 */
#include "mapper.h"

#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <vka/vka.h>
#include <string.h>
#include <stdio.h>

#include "mapper_sel4.h"

static seL4_CapRights_t rights_of(int prot)
{
    /* Sin grant ni grant-reply: una pagina de datos no transporta caps. */
    return seL4_CapRights_new(0, 0,
                              (prot & DAVE_PROT_READ)  ? 1 : 0,
                              (prot & DAVE_PROT_WRITE) ? 1 : 0);
}

static seL4_X86_VMAttributes attrs_of(int prot)
{
    if (prot & DAVE_PROT_EXEC) return seL4_X86_Default_VMAttributes;
    return (seL4_X86_VMAttributes)(seL4_X86_Default_VMAttributes |
                                   seL4_X86_ExecuteNever);
}

static int s4_map_run(void *user, uint64_t vaddr, uint64_t n_pages, int prot)
{
    dave_sel4_map_t *m = (dave_sel4_map_t *)user;
    if (m->n_res >= DAVE_SEL4_MAX_RES) {
        /* Se dice.  Un -1 mudo aqui llega arriba como
         * STATUS_INSUFFICIENT_RESOURCES y se lee como que el programa pidio
         * demasiado, cuando el que se quedo corto es el registro. */
        if (!m->n_res_full)
            printf("[dave] map_run · registro de reservas LLENO (%d) · "
                   "las commits siguientes se rechazan\n", DAVE_SEL4_MAX_RES);
        m->n_res_full++;
        return -1;
    }

    size_t bytes = (size_t)(n_pages * DAVE_PAGE_SIZE);
    seL4_CapRights_t r = rights_of(prot);

    reservation_t res = vspace_reserve_range_at(m->client, (void *)(uintptr_t)vaddr,
                                                bytes, r, 1 /* cacheable */);
    if (res.res == NULL) {
        printf("[dave] map_run · reserve(0x%lx,%zu) fallo\n",
               (unsigned long)vaddr, bytes);
        return -1;
    }

    for (uint64_t i = 0; i < n_pages; ++i) {
        void *pv = (void *)(uintptr_t)(vaddr + i * DAVE_PAGE_SIZE);
        if (vspace_new_pages_at_vaddr(m->client, pv, 1, seL4_PageBits, res) != 0) {
            printf("[dave] map_run · new_pages(0x%lx) fallo en la pagina "
                   "%llu de %llu · se devuelven las %llu ya puestas\n",
                   (unsigned long)(uintptr_t)pv,
                   (unsigned long long)i, (unsigned long long)n_pages,
                   (unsigned long long)i);
            /* LAS QUE YA SE PUSIERON SE DEVUELVEN.
             *
             * Antes solo se liberaba la reserva, y las `i` paginas mapeadas
             * se quedaban — con su cslot.  Para una corrida de carga daba
             * igual, porque si la imagen no mapea la caja no arranca.  Pero
             * esta misma funcion sirve ahora a cada MEM_COMMIT, y ahi el
             * fallo es NORMAL: una caja pide mas de lo que hay, se le dice
             * que no, y sigue viva.  Cada intento fallido se llevaba un
             * trozo del arena para siempre.
             *
             * Y no era un goteo.  La suite de conformidad llega a pedir
             * 0xDEADBEEF bytes de una vez (~3,7 GiB · 917.000 paginas)
             * porque daVE le contesto a SystemHandleInformation sin poner
             * ReturnLength.  Ese unico intento vaciaba el arena entero antes
             * de rendirse, y lo que moria despues no era la caja: era el
             * servidor raiz, en una asercion dentro de vspace.c. */
            if (i) vspace_unmap_pages(m->client, (void *)(uintptr_t)vaddr,
                                      (size_t)i, seL4_PageBits, m->vka);
            vspace_free_reservation(m->client, res);
            return -1;
        }

        /* Y AHORA LOS ATRIBUTOS.  new_pages_at_vaddr usa los por defecto, que
         * no llevan ExecuteNever · sin esto, una seccion de datos del PE
         * quedaria ejecutable y daVE repetiria el agujero que lucAs tuvo
         * durante todo el puerto. */
        if (!(prot & DAVE_PROT_EXEC)) {
            seL4_CPtr fr = vspace_get_cap(m->client, pv);
            if (fr != seL4_CapNull)
                (void)seL4_X86_Page_Map(fr, m->client_vroot, (seL4_Word)(uintptr_t)pv,
                                        rights_of(prot), attrs_of(prot));
        }
    }

    m->res[m->n_res].vaddr   = vaddr;
    m->res[m->n_res].n_pages = n_pages;
    m->res[m->n_res].res     = res;
    m->n_res++;
    return 0;
}

static int s4_copy_in(void *user, uint64_t vaddr, const void *src, uint64_t n)
{
    dave_sel4_map_t *m = (dave_sel4_map_t *)user;
    const uint8_t *s = (const uint8_t *)src;

    /* Pagina por pagina a traves de un mapeo TEMPORAL del cargador.  Es lo que
     * permite escribir en una corrida R-X sin que la caja la vea escribible ni
     * un instante: "temporalmente escribible" es como se pierde W^X sin que
     * nadie lo haya decidido. */
    uint64_t done = 0;
    while (done < n) {
        uint64_t at   = vaddr + done;
        uint64_t off  = at & (DAVE_PAGE_SIZE - 1);
        uint64_t take = DAVE_PAGE_SIZE - off;
        if (take > n - done) take = n - done;

        void *pv = (void *)(uintptr_t)(at - off);
        seL4_CPtr fr = vspace_get_cap(m->client, pv);
        if (fr == seL4_CapNull) {
            printf("[dave] copy_in · sin frame en 0x%lx\n",
                   (unsigned long)(uintptr_t)pv);
            return -1;
        }
        void *local = sel4utils_dup_and_map(m->vka, m->loader, fr, seL4_PageBits);
        if (!local) {
            printf("[dave] copy_in · dup_and_map(0x%lx) fallo\n",
                   (unsigned long)(uintptr_t)pv);
            return -1;
        }
        memcpy((uint8_t *)local + off, s + done, (size_t)take);
        sel4utils_unmap_dup(m->vka, m->loader, local, seL4_PageBits);
        done += take;
    }
    return 0;
}

static void s4_unmap_run(void *user, uint64_t vaddr, uint64_t n_pages)
{
    dave_sel4_map_t *m = (dave_sel4_map_t *)user;

    /* LAS PAGINAS PRIMERO, Y UNA POR UNA.
     *
     * Este bucle antes no existia: la funcion buscaba una reserva cuyo
     * `vaddr` coincidiera EXACTAMENTE y, si no la encontraba, se iba sin
     * hacer nada y sin decirlo.  Para deshacer el mapeo de una imagen que se
     * acababa de mapear eso alcanzaba, porque el rango era el mismo objeto.
     *
     * Para un NtFreeVirtualMemory no alcanza ni de lejos.  El rango que un
     * programa libera no tiene por que ser el que pidio: NT deja liberar un
     * trozo de una reserva, y daVE ademas redondea.  Cada vez que no
     * coincidia, los frames —y su cslot— se quedaban puestos con el modelo
     * diciendo que el rango estaba libre.
     *
     * Asi que se desmapea POR PAGINA sobre el rango pedido, tenga la forma
     * que tenga, saltando las que no estan mapeadas · a esta funcion se le
     * pide de mas a proposito (el desenrollado de un mapeo a medias no lleva
     * la cuenta de por donde iba). */
    for (uint64_t i = 0; i < n_pages; ++i) {
        void *pv = (void *)(uintptr_t)(vaddr + i * DAVE_PAGE_SIZE);
        if (vspace_get_cap(m->client, pv) == seL4_CapNull) continue;
        /* Con `m->vka`: es lo que DEVUELVE el frame y su cslot.  Sin el, la
         * pagina desaparece del vspace y el cap se queda — que es como se
         * agota un cspace sin que ninguna llamada falle. */
        vspace_unmap_pages(m->client, pv, 1, seL4_PageBits, m->vka);
    }

    /* Y ahora las reservas que el rango cubre ENTERAS.  Una reserva cubierta
     * a medias se deja: liberarla haria que el resto del rango quedara sin
     * reserva pero con paginas, que es peor que un poco de contabilidad de
     * mas.  Se pierde la entrada, no los caps — y los caps eran el recurso
     * que se acababa. */
    uint64_t end = vaddr + n_pages * DAVE_PAGE_SIZE;
    for (int i = 0; i < m->n_res; ) {
        uint64_t rb = m->res[i].vaddr;
        uint64_t re = rb + m->res[i].n_pages * DAVE_PAGE_SIZE;
        if (rb >= vaddr && re <= end) {
            vspace_free_reservation(m->client, m->res[i].res);
            /* Se saca del registro · dejarla dentro haria que un segundo
             * desenrollado la liberara dos veces, y un doble free de caps es
             * justo lo que el libro de caps de lucAs esta para impedir. */
            m->res[i] = m->res[m->n_res - 1];
            m->n_res--;
        } else {
            ++i;
        }
    }
}

void dave_mapper_sel4_bind(dave_map_backend_t *be, dave_sel4_map_t *m)
{
    be->user      = m;
    be->map_run   = s4_map_run;
    be->copy_in   = s4_copy_in;
    be->unmap_run = s4_unmap_run;
}
