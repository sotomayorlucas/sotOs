/*
 * sotOs · tabla de VMAs · que proteccion tiene cada rango de memoria.
 *
 * POR QUE EXISTE
 * --------------
 * fork() copiaba cada region al hijo con seL4_ReadWrite INCONDICIONAL
 * (src/orch/fork.c), sin mirar el prot del padre.  Efecto: despues de un fork
 * toda la proteccion de memoria del proceso desaparece — W^X, las paginas de
 * guarda y los mapeos de solo lectura vuelven a ser RW en el hijo, en
 * silencio.  Como huella de sandbox es de las mas baratas de explotar:
 * forkear y escribir donde no se deberia poder.
 *
 * El arreglo necesita el prot del padre POR PAGINA, y nadie lo guardaba:
 * resv_regions[].prot cubre las reservas, no los mapeos comunes.  Esta tabla
 * lo guarda, mmap/mprotect la mantienen y fork la consulta.
 *
 * ESTA SEPARADA Y EN TIPOS PLANOS por la misma razon que fasync_table.h: es
 * logica de rangos con particion, o sea exactamente lo que un test de host
 * prueba en un segundo y una corrida de oraculo tarda cincuenta minutos en
 * insinuar.  El test (src/test/vma_unit/) compila ESTE archivo, no una copia.
 *
 * SEMANTICA
 * ---------
 * Rangos [start, end) con un prot, sin solapes.  Escribir un rango nuevo
 * RECORTA lo que se cruce: eso es un mprotect parcial, que parte una VMA en
 * dos, y es el caso que hay que hacer bien — un mprotect de una pagina en el
 * medio de un mapeo de diez deja tres rangos, no uno.
 *
 * Una direccion sin entrada devuelve VMA_PROT_DESCONOCIDO.  El llamador
 * decide: fork mapea RW en ese caso, que es el comportamiento de hoy y evita
 * que una VMA no registrada rompa un proceso.  Degradar es preferible a
 * romper, y decirlo es preferible a inventar.
 */

#ifndef SOTOS_LUCAS_VMA_TABLE_H
#define SOTOS_LUCAS_VMA_TABLE_H

#include <stdint.h>

#define VMA_TABLE_MAX        64
#define VMA_PROT_DESCONOCIDO (-1)

typedef struct {
    uint64_t start;   /* inclusive · 0 = entrada libre */
    uint64_t end;     /* exclusive */
    int      prot;    /* PROT_* de Linux */
} vma_entry_t;

typedef struct { vma_entry_t e[VMA_TABLE_MAX]; } vma_table_t;

/* Registra [start, end) con `prot`, recortando y partiendo lo que se cruce.
 * Devuelve 0, o -1 si la tabla se lleno (el rango queda sin registrar y el
 * llamador lo vera como DESCONOCIDO, que es la degradacion segura). */
int vma_table_set(vma_table_t *t, uint64_t start, uint64_t end, int prot);

/* Saca [start, end) · lo usa munmap.  Recorta y parte igual que set. */
void vma_table_clear(vma_table_t *t, uint64_t start, uint64_t end);

/* El prot de la pagina que contiene `va`, o VMA_PROT_DESCONOCIDO. */
int vma_table_prot(const vma_table_t *t, uint64_t va);

/* Cuantas entradas en uso · para tests y diagnostico. */
int vma_table_count(const vma_table_t *t);

/* Suma de bytes de todos los rangos · es el espacio de direcciones que el
 * proceso tiene mapeado o reservado, o sea lo que RLIMIT_AS acota. */
uint64_t vma_table_total(const vma_table_t *t);

/* ¿Hay ALGO registrado que se cruce con [start, end)?
 *
 * Lo pregunta MAP_FIXED_NOREPLACE, que tiene que fallar con EEXIST si el rango
 * pedido ya esta ocupado — aunque sea por una sola pagina — en vez de reubicar
 * o de pisar lo que habia.  Responde 1 al primer solape.
 *
 * Alcance honesto: esta tabla sabe de lo que mmap/mprotect registraron, no del
 * texto, la pila ni el brk.  Un NOREPLACE sobre el segmento de codigo contesta
 * "libre" y no lo esta.  Es una respuesta incompleta, no una mentira: lo que
 * afirma es correcto, lo que no sabe no lo inventa. */
int vma_table_any(const vma_table_t *t, uint64_t start, uint64_t end);

#endif /* SOTOS_LUCAS_VMA_TABLE_H */
