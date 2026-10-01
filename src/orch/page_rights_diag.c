/*
 * sotOs · diagnostico · ¿un sot_X86_Page_Map con derechos restringidos
 * restringe de verdad?
 *
 * POR QUE EXISTE
 * --------------
 * Tres death tests de gVisor fallan porque una escritura sobre una pagina
 * PROT_READ no falla:
 *
 *   MMapTest.ReadOnlyDeath          · escribe sobre un mmap PROT_READ
 *   MMapTest.MprotectReadOnlyDeath  · mprotect(PROT_READ) y escribe
 *   MMapTest.NoProtExecDeath        · ejecuta sobre una pagina no ejecutable
 *
 * Tres hipotesis sobre el camino de mmap fueron refutadas por medicion (ver
 * docs/gvisor-oracle-findings.md).  Lo que quedo en pie es una premisa que el
 * arbol da por hecho en DOS comentarios — "the mprotect idiom": que un
 * sot_X86_Page_Map sobre un frame ya mapeado cambia los derechos del mapeo.
 * handlers_proc.c (mprotect) y handlers_mem.c (commit_reserved) dependen los
 * dos de eso, y los dos tests que dependen de ellos fallan.
 *
 * Si la premisa es falsa, mprotect nunca restringio nada en este arbol, y eso
 * es mas grande que tres death tests: toca W^X, las paginas de guarda y todo
 * lo que el sistema declara como contencion de memoria.
 *
 * COMO LEER EL RESULTADO
 * ----------------------
 * El diagnostico escribe sobre una pagina que acaba de re-mapear como
 * solo-lectura.  Las dos salidas son informativas:
 *
 *   - imprime "ESCRITURA PASO"  -> los derechos NO se aplican.  El defecto
 *     esta en como seL4 recibe la peticion, no en el camino de mmap.
 *   - orch faulta y muere       -> los derechos SI se aplican sobre un frame
 *     recien mapeado, y el defecto esta en el camino que usan mmap/mprotect.
 *
 * Que la segunda salida mate a orch es deliberado: es un diagnostico de una
 * corrida, detras de un flag de compilacion, y el serial captura el mensaje
 * del kernel antes de morir.  Un diagnostico que no puede fallar no mide nada
 * — la misma leccion que el detector de atascos del oraculo.
 *
 *   cd build && cmake -DSOTOS_DIAG=ON .. && cd .. && just build-full
 *
 * ESTADO · INCOMPLETO, y conviene decir donde exactamente.
 *
 * El diagnostico corre y llega hasta el mapeo, pero se frena antes de la
 * prueba porque no consigue una reserva en el vspace de orch:
 *
 *     [diag-rights] mapeada RW en 0x21000000 · escrita · lee 0xa11ce
 *     [diag-rights] vspace_get_cap dio 0 · omitido        <- v1
 *     [diag-rights] reserve fallo · omitido               <- v2 y v3
 *
 * v1 uso vspace_new_pages + vspace_get_cap · mapeo y escribio bien, y despues
 * vspace_get_cap DEVOLVIO 0 para esa misma pagina.  Eso es un hallazgo por si
 * solo: todo el arbol guarda sus caminos de re-mapeo detras de
 * `lucas_is_real_frame(vspace_get_cap(...))`, y si esa consulta puede dar 0
 * para una pagina mapeada, esos caminos se saltean paginas en silencio.
 *
 * v2 fijo la direccion en 0x30000000 · ya estaba ocupada.
 * v3 dejo elegir al allocator (vspace_reserve_range) · tambien fallo.
 *
 * Lo que falta es saber QUE vspace devuelve orch_parent_vspace_ptr() y si
 * admite reservas nuevas en esta etapa del bootstrap.  Es plomeria de orch, no
 * del experimento: la logica de los pasos 2-4 esta escrita y no cambia.
 */

#ifdef SOTOS_DIAG_PAGE_RIGHTS

#include <lucas/gm.h>
#include <sotapi/sotapi.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <vspace/vspace.h>
#include <stdio.h>

extern vka_t    *orch_vka(void);
extern vspace_t *orch_parent_vspace_ptr(void);

void orch_page_rights_diag(void)
{
    vka_t    *vka = orch_vka();
    vspace_t *vs  = orch_parent_vspace_ptr();
    if (!vka || !vs) { printf("[diag-rights] sin vka/vspace · omitido\n"); return; }

    vka_object_t frame;
    if (vka_alloc_frame(vka, sot_PageBits, &frame)) {
        printf("[diag-rights] vka_alloc_frame fallo · omitido\n"); return;
    }

    /* 1 · reservar un rango y mapear NUESTRA cap de frame, a mano.
     *
     * La primera version usaba vspace_new_pages + vspace_get_cap y se freno
     * ahi: vspace_get_cap devolvio 0 para una pagina recien mapeada en la que
     * la escritura funciono.  Ese es un hallazgo por si solo — y ademas el
     * motivo de no depender de el aca: el diagnostico tiene que medir los
     * derechos, no la contabilidad de sotutils.  Usamos frame.cptr, que la
     * conocemos porque la asignamos nosotros. */
    /* Que el allocator elija · la primera version fijaba 0x30000000 y la
     * reserva fallo porque ese rango ya estaba ocupado en el vspace de orch. */
    void *res_va = NULL;
    reservation_t res = vspace_reserve_range(vs, 4096, sot_ReadWrite, 1, &res_va);
    if (!res.res || !res_va) { printf("[diag-rights] reserve fallo · omitido\n"); return; }
    const sot_word_t DIAG_VA = (sot_word_t)res_va;

    sot_cap_t fr = frame.cptr;
    int e0 = sot_X86_Page_Map(fr, vspace_get_root(vs), DIAG_VA,
                               sot_ReadWrite, sot_X86_Default_VMAttributes);
    if (e0) { printf("[diag-rights] Page_Map(RW) err=%d · omitido\n", e0); return; }

    volatile unsigned *p = (volatile unsigned *)DIAG_VA;
    *p = 0xA11CE;
    printf("[diag-rights] mapeada RW en 0x%lx · escrita · lee 0x%x\n",
           (unsigned long)DIAG_VA, *p);

    /* 2 · re-mapear SOLO LECTURA, igual que "the mprotect idiom" del arbol */
    int err = sot_X86_Page_Map(fr, vspace_get_root(vs), DIAG_VA,
                                sot_CanRead, sot_X86_Default_VMAttributes);
    printf("[diag-rights] Page_Map(CanRead) SOBRE MAPEADA · err=%d\n", err);

    /* 3 · la prueba · si esto imprime, los derechos no se aplicaron */
    *p = 0xDEAD;
    printf("[diag-rights] ESCRITURA PASO tras CanRead · lee 0x%x "
           "· LOS DERECHOS NO SE APLICAN\n", *p);

    /* 4 · y ahora la variante correcta segun el idioma de shm_pool.c:
     *     restringir en la CAP (cnode_copy con sot_CanRead) y mapear ESA. */
    {
        cspacepath_t src, dst;
        vka_cspace_make_path(vka, fr, &src);
        if (vka_cspace_alloc_path(vka, &dst) == 0 &&
            vka_cnode_copy(&dst, &src, sot_CanRead) == 0) {
            (void)gm_unmap_frame(fr);
            int e2 = sot_X86_Page_Map(dst.capPtr, vspace_get_root(vs),
                                       DIAG_VA, sot_CanRead,
                                       sot_X86_Default_VMAttributes);
            printf("[diag-rights] Page_Map(cap RESTRINGIDA) · err=%d\n", e2);
            *p = 0xBEEF;
            printf("[diag-rights] ESCRITURA PASO con cap restringida · lee 0x%x "
                   "· tampoco se aplican\n", *p);
        }
    }
}

#endif /* SOTOS_DIAG_PAGE_RIGHTS */
