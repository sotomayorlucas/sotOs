/*
 * sotOs · cuanto puede preguntar el señuelo por DNS con la salida guardada.
 *
 * En `guarded` el puerto 53 sale hacia los dos resolvedores de sotOs, porque sin nombres la red parece rota.  Pero un
 * nombre es un mensaje: `datos-robados.lo-que-sea.com` llega al dueño de ese dominio por cualquier resolvedor, y con
 * cientos por minuto eso es un tunel (iodine, dnscat2).  Este medidor deja pasar lo que pregunta una persona o un `apt`
 * y corta lo demas (S-044).
 *
 * Es UNO para todo el señuelo, no uno por sesion ni por proceso: abrir otra sesion no da mas.  Se cuenta el datagrama
 * entero, porque los datos pueden ir en cualquier parte de el.
 *
 * Modulo puro: just test-dns-meter-unit.
 */
#ifndef LUCAS_DNS_METER_H
#define LUCAS_DNS_METER_H

#include <stdint.h>

#define DNS_METER_BURST   12288u    /* unas 250 consultas corrientes de una vez */
#define DNS_METER_PER_SEC 24u       /* y despues, unas 2000 por hora */
#define DNS_METER_REOPEN  (DNS_METER_BURST / 2)     /* cerrado, no abre hasta juntar esto: unos cuatro minutos */

enum dns_meter { DNS_PASS = 0, DNS_CUT_NOW, DNS_CUT };

/* ¿Puede salir una consulta de `len` bytes en el segundo `now`?  DNS_CUT_NOW es la que cierra: una vez por cierre, y en
 * *queries y *bytes queda lo que habia salido desde la vez anterior. */
enum dns_meter dns_meter_take(uint32_t len, uint64_t now, uint32_t *queries, uint32_t *bytes);

#endif
