/*
 * daVE · credencial del operador · LA PUERTA, HECHA BIEN.
 *
 * La consola de armado (console.c) no verifica la contrasena a proposito: es
 * pura y no debe cargar un secreto.  Este modulo es el verificador, y esta
 * separado para que el secreto viva en UN solo lugar y para poder probarlo.
 *
 * QUE HACE, Y POR QUE ASI
 *
 *  - NO guarda la contrasena.  Guarda un digest SALADO e ITERADO (SHA-256 en
 *    cadena, estilo PBKDF).  `strings` sobre el binario no revela nada: el
 *    plaintext no esta.  Cambiar la contrasena es regenerar el digest, no
 *    tocar codigo (ver la herramienta tools/opcred-gen).
 *  - Compara en TIEMPO CONSTANTE.  Un `memcmp` que corta en el primer byte
 *    distinto filtra, por su latencia, cuantos bytes acerto un atacante — un
 *    oraculo clasico.  Aca el compare mira los 32 bytes siempre.
 *  - Itera para encarecer el ataque OFFLINE (si alguien saca el binario y el
 *    salt): cada intento cuesta DAVE_OPCRED_ITERS hashes, no uno.
 *
 * Esto NO es el limite de seguridad de la caja — para eso estan los tiers y el
 * contenimiento.  Es la puerta de una consola que ya corre en el lado de
 * confianza (la vista de la verdad, local, jamas por SSH).  Endurecerla evita
 * que un secreto quede en claro y deja el ingreso como un acto deliberado.
 */
#ifndef DAVE_OPCRED_H
#define DAVE_OPCRED_H

#include <stdint.h>

#define DAVE_OPCRED_SALT_LEN 16
#define DAVE_OPCRED_ITERS    100000u   /* costo por intento · tuneable */

/* 1 si la contrasena coincide con el digest guardado, 0 si no.  Borra su
 * copia del hash al salir. */
int  dave_opcred_verify(const char *pw, uint32_t pw_len);

/* out[32] = hash salado e iterado de (pw).  Expuesto para la herramienta que
 * genera el digest y para el test — no lee el digest guardado, lo COMPUTA. */
void dave_opcred_derive(const char *pw, uint32_t pw_len, uint8_t out[32]);

#endif /* DAVE_OPCRED_H */
