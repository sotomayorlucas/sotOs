/*
 * sotOs · STO compile-time limits
 *
 * Todos los buffers del registry tienen tamaño fijo. Sin malloc en sotOs.
 * Cambiar estos números requiere rebuild + reasoning sobre memoria total.
 */

#ifndef SOTOS_STO_LIMITS_H
#define SOTOS_STO_LIMITS_H

/* Max active transactions across all sessions of one server instance. */
#define STO_MAX_TX              64

/* Max objects in a single tx's read or write set. */
#define STO_MAX_OBJ_PER_TX      32

/* Max committed entries kept in the in-memory log (for OCC validation). */
#define STO_MAX_COMMIT_LOG      128

/* Max wrapped caps tracked by the server across all sessions. */
#define STO_MAX_WRAPPED_CAPS    256

/* Max wrapped caps that can belong to a single tx (sweep cost in abort). */
#define STO_MAX_WRAPPED_PER_TX  16

/* v4 · plano de DATOS (almacen de objetos con contenido, versiones y deshacer).  Todo de tamano fijo, como el resto. */

/* Palabras de 64 bits que lleva el contenido de un objeto. */
#define STO_OBJ_WORDS           4

/* Objetos vivos en el almacen (no cuenta los objetos que solo se rastrean en un read/write set legado). */
#define STO_MAX_OBJECTS         64

/* Objetos con CONTENIDO que una sola transaccion puede dejar en etapa (y, por lo tanto, deshacer de una vez). */
#define STO_MAX_VAL_PER_TX      8

/* Transacciones confirmadas con contenido que se recuerdan para poder deshacerlas.  Al llenarse se olvida la mas vieja:
 * deshacerla da STO_NOT_UNDOABLE (no hay imagen anterior que restaurar), no un resultado silenciosamente equivocado. */
#define STO_MAX_HISTORY         32

#endif /* SOTOS_STO_LIMITS_H */
