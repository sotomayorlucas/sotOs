/*
 * daVE · el TOKEN mas chico que las aserciones de la suite piden
 *
 * NO es el modelo de seguridad de NT.  Windows real encadena un token a un
 * grupo de SIDs, una lista de privilegios con estado (habilitado/deshabilitado
 * /default-on), niveles de integridad y una politica de herencia completa; eso
 * es un subsistema aparte, no una syscall suelta.
 *
 * Lo que la suite de Wine mide hoy (om.c:1980, om.c:2153-2174, om.c:3257-3269,
 * info.c:2214-2223) es mas angosto: que el handle se pueda ABRIR, DUPLICAR,
 * y que devuelva SU DUEÑO cuando se pregunta — no que la caja imponga una
 * politica de acceso real sobre el.  daVE no tiene ADMIN vs usuario limitado
 * todavia, asi que modelar "ajustar un privilegio que no se tiene" de verdad
 * (SE_PRIVILEGE_NOT_ALL_ASSIGNED) es la respuesta HONESTA, no una simulacion:
 * el token sintetico no arranca con privilegios habilitados, y decir que si
 * los tiene seria mentirle a una muestra que pregunta si es admin.
 */
#ifndef DAVE_NT_TOKEN_H
#define DAVE_NT_TOKEN_H

int dave_token_register(void);

#endif
