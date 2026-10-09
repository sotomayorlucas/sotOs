/*
 * daVE · LA PERSONA QUE PROYECTA LA CAJA WINDOWS
 *
 * La persona con os = "windows" (persona/win-desk-01.toml): usuario, maquina, dominio, perfil y procesadores salen de ahi y de
 * ningun otro lado.  Sin ella (un catalogo sin la Windows) queda la activa, que es lo que habia antes.  Un solo acceso para que
 * el entorno, el token y el registro no puedan mirar personas distintas — fue exactamente el defecto: COMPUTERNAME salia de la
 * persona Linux activa y USERDOMAIN estaba escrito a mano.
 */
#ifndef DAVE_NT_DAVE_PERSONA_H
#define DAVE_NT_DAVE_PERSONA_H
#include <persona/persona.h>

static inline const Persona *dave_persona(void)
{
    const Persona *p = persona_windows();
    return p ? p : persona_active();
}

#endif
