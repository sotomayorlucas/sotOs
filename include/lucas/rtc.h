/*
 * sotOs · la hora de la placa, como la lee cualquier Linux al arrancar.
 *
 * Hasta el 2026-12-30 la fecha de pared era una constante compilada, salvo que alguien pasara
 * `opt/sotos/epoch`, y ni la flota ni scripts/sotos-run.sh la pasaban (S-029).  Cada arranque era el mismo
 * dia de septiembre, y ningun HTTPS verificado andaba con un certificado emitido despues.
 *
 * Modulo puro: recibe los registros del MC146818 ya leidos.  La lectura esta en src/orch/serial_aux.c.
 * just test-rtc-unit
 */
#ifndef LUCAS_RTC_H
#define LUCAS_RTC_H

#include <stdint.h>

#define RTC_B_24H    0x02u
#define RTC_B_BINARY 0x04u

struct rtc_regs { uint8_t sec, min, hour, day, mon, year, status_b; };

/* Segundos desde 1970, o 0 si lo leido no es una fecha.  El chip da dos cifras de año: 20xx. */
uint64_t rtc_epoch(const struct rtc_regs *r);

#endif
